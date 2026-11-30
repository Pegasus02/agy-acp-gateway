package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestOpenLinuxPTY_AllocatesBidirectionalTTY(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("PTY ioctl path only applies on linux/darwin, got %s", runtime.GOOS)
	}
	master, slave, err := openLinuxPTY()
	if err != nil {
		t.Fatalf("openLinuxPTY failed on %s: %v", runtime.GOOS, err)
	}
	defer master.Close()
	defer slave.Close()

	const payload = "oauth-test-code\n"
	if _, err := master.WriteString(payload); err != nil {
		t.Fatalf("write to PTY master failed: %v", err)
	}
	buf := make([]byte, 64)
	n, err := slave.Read(buf)
	if err != nil {
		t.Fatalf("read from PTY slave failed: %v", err)
	}
	if got := string(buf[:n]); !strings.Contains(got, "oauth-test-code") {
		t.Fatalf("expected PTY slave to receive payload, got %q", got)
	}
}

func TestBuildOAuthSubprocessEnv_DarwinKeychainIsolationAndSecretStripping(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/Users/hostuser",
		"BROWSER=/usr/bin/open",
		"AGY_API_KEYS=sk-master-secret",
		"AGY_DASHBOARD_PASSWORD=dash-admin-secret",
		"AGY_DASHBOARD_PASSWORD_FILE=/etc/agy/dash.pw",
		"AGY_CLIENT_KEYS_FILE=/data/client_keys.json",
		"AGY_UPSTREAM_PROXY=http://u:p@127.0.0.1:7890",
		"AGY_DASHBOARD_PEERS=http://peer:18891",
		"GEMINI_API_KEY=leaked-gemini",
		"AGY_RESIN_PROXY_TOKEN=resin-tok",
	}
	darwinEnv := buildAccountSubprocessEnvForGOOS(base, "darwin", "/tmp/acc-home", "http://127.0.0.1:7890", "BROWSER=/bin/false")
	envMap := make(map[string]string, len(darwinEnv))
	for _, kv := range darwinEnv {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	if envMap["SSH_CONNECTION"] != "1 1 1 1" {
		t.Fatalf("expected darwin OAuth subprocess env to inject SSH_CONNECTION='1 1 1 1' for Keychain isolation, got %q", envMap["SSH_CONNECTION"])
	}
	if envMap["HOME"] != "/tmp/acc-home" {
		t.Fatalf("expected isolated HOME=/tmp/acc-home, got %q", envMap["HOME"])
	}
	if envMap["BROWSER"] != "/bin/false" {
		t.Fatalf("expected BROWSER=/bin/false, got %q", envMap["BROWSER"])
	}
	if envMap["HTTP_PROXY"] != "http://127.0.0.1:7890" || envMap["HTTPS_PROXY"] != "http://127.0.0.1:7890" {
		t.Fatalf("expected account proxy injected, got HTTP_PROXY=%q HTTPS_PROXY=%q", envMap["HTTP_PROXY"], envMap["HTTPS_PROXY"])
	}
	for _, forbidden := range []string{
		"AGY_API_KEYS",
		"AGY_DASHBOARD_PASSWORD",
		"AGY_DASHBOARD_PASSWORD_FILE",
		"AGY_CLIENT_KEYS_FILE",
		"AGY_UPSTREAM_PROXY",
		"AGY_DASHBOARD_PEERS",
		"GEMINI_API_KEY",
		"AGY_RESIN_PROXY_TOKEN",
	} {
		if _, leaked := envMap[forbidden]; leaked {
			t.Fatalf("expected %s to be stripped from OAuth subprocess env", forbidden)
		}
	}

	// Preserve real SSH_CONNECTION when already present on darwin, and do not inject fake SSH_CONNECTION on linux.
	withSSH := buildAccountSubprocessEnvForGOOS(append(base, "SSH_CONNECTION=10.0.0.1 5555 10.0.0.2 22"), "darwin", "/tmp/acc-home", "http://127.0.0.1:7890", "BROWSER=/bin/false")
	sshCount := 0
	for _, kv := range withSSH {
		if strings.HasPrefix(kv, "SSH_CONNECTION=") {
			sshCount++
			if kv != "SSH_CONNECTION=10.0.0.1 5555 10.0.0.2 22" {
				t.Fatalf("expected existing SSH_CONNECTION preserved, got %q", kv)
			}
		}
	}
	if sshCount != 1 {
		t.Fatalf("expected exactly 1 SSH_CONNECTION entry, got %d", sshCount)
	}

	linuxEnv := buildAccountSubprocessEnvForGOOS(base, "linux", "/tmp/acc-home", "http://127.0.0.1:7890", "BROWSER=/bin/false")
	for _, kv := range linuxEnv {
		if strings.HasPrefix(kv, "SSH_CONNECTION=") {
			t.Fatalf("did not expect synthetic SSH_CONNECTION on linux, got %q", kv)
		}
	}
}

func TestSummarizeOAuthFailureOutput(t *testing.T) {
	raw := strings.Join([]string{
		"Authentication required. Please visit the URL to log in:",
		"  https://accounts.google.com/o/oauth2/auth?access_type=offline&client_id=123456&code_challenge=abcdef&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&response_type=code&scope=openid&state=xyz",
		"",
		"Waiting for authentication (timeout 60s)...",
		"Or, paste the authorization code here and press Enter:",
		`Error: authentication failed: token exchange failed: Post "https://oauth2.googleapis.com/token": proxyconnect tcp: dial tcp 127.0.0.1:7890: connect: connection refused`,
		"error: authentication failed or timed out",
	}, "\n")

	got := summarizeOAuthFailureOutput(raw)
	if strings.Contains(got, "https://accounts.google.com/o/oauth2/auth") {
		t.Fatalf("expected OAuth URL boilerplate to be stripped, got %q", got)
	}
	if !strings.Contains(got, "connection refused") {
		t.Fatalf("expected real error reason to be preserved, got %q", got)
	}

	bannerOnly := "Authentication required. Please visit the URL to log in:\n  https://accounts.google.com/o/oauth2/auth?state=1"
	if got := summarizeOAuthFailureOutput(bannerOnly); got != bannerOnly {
		t.Fatalf("expected fallback to trimmed original output when no error lines remain, got %q", got)
	}
}

func TestOAuthAndEgressProxyRedactionBeforeTruncationBoundary(t *testing.T) {
	const proxyURL = "http://proxyuser:SuperSecretProxyPass999@127.0.0.1:1"

	// Place proxy URL straddling both the 200-rune and 240-rune truncation boundaries so truncating
	// before redacting would slice off "@127.0.0.1:1" and leak "proxyuser:SuperSecret...".
	for _, limit := range []int{200, 240} {
		prefix := strings.Repeat("x", limit-24) + " dial "
		rawMsg := prefix + proxyURL + ": connection refused"
		got := truncateRunes(redactAccountErrorString(rawMsg, proxyURL), limit)
		if utf8.RuneCountInString(got) > limit {
			t.Fatalf("expected truncated rune count <= %d, got %d", limit, utf8.RuneCountInString(got))
		}
		if strings.Contains(got, "SuperSecret") || strings.Contains(got, "proxyuser") {
			t.Fatalf("proxy credentials leaked across %d-rune boundary: %q", limit, got)
		}
	}

	if runtime.GOOS == "windows" {
		return
	}

	am, _ := setupRound3AccountTestEnv(t)
	accB, ok := am.GetAccount("acct-b")
	if !ok {
		t.Fatal("expected acct-b")
	}
	accB.ProxyPreset = "custom"
	accB.CustomProxy = proxyURL
	if _, err := am.UpsertAccount(accB); err != nil {
		t.Fatalf("upsert acct-b custom proxy: %v", err)
	}

	tmpDir := t.TempDir()
	origBin := PatchedAgyBin
	t.Cleanup(func() { PatchedAgyBin = origBin })

	// 1. StartOAuthLogin failure straddling 200-rune boundary.
	failStartScript := filepath.Join(tmpDir, "fake-oauth-fail-start.sh")
	startPad := strings.Repeat("s", 176)
	scriptStart := "#!/bin/sh\necho \"" + startPad + " proxyconnect " + proxyURL + " refused\"\nexit 1\n"
	if err := os.WriteFile(failStartScript, []byte(scriptStart), 0o755); err != nil {
		t.Fatal(err)
	}
	PatchedAgyBin = failStartScript
	_, startErr := am.StartOAuthLogin("acct-b")
	if startErr == nil {
		t.Fatal("expected StartOAuthLogin error")
	}
	if strings.Contains(startErr.Error(), "SuperSecret") || strings.Contains(startErr.Error(), "proxyuser") {
		t.Fatalf("StartOAuthLogin leaked proxy credentials across 200-rune boundary: %v", startErr)
	}

	// 2. SubmitOAuthCode failure straddling 240-rune boundary.
	failSubmitScript := filepath.Join(tmpDir, "fake-oauth-fail-submit.sh")
	submitPad := strings.Repeat("e", 216)
	scriptSubmit := "#!/bin/sh\n" +
		"echo \"https://accounts.google.com/o/oauth2/auth?state=test123\"\n" +
		"read code\n" +
		"rm -f \"$HOME/.gemini/antigravity-cli/antigravity-oauth-token\"\n" +
		"echo \"" + submitPad + " token exchange " + proxyURL + " refused\"\n" +
		"exit 1\n"
	if err := os.WriteFile(failSubmitScript, []byte(scriptSubmit), 0o755); err != nil {
		t.Fatal(err)
	}
	PatchedAgyBin = failSubmitScript
	authURL, err := am.StartOAuthLogin("acct-b")
	if err != nil || !strings.HasPrefix(authURL, "https://accounts.google.com/o/oauth2/auth") {
		t.Fatalf("expected StartOAuthLogin authURL, got %q err=%v", authURL, err)
	}
	_, _, submitErr := am.SubmitOAuthCode("acct-b", "4/test-auth-code")
	if submitErr == nil {
		t.Fatal("expected SubmitOAuthCode error when no token is written")
	}
	if strings.Contains(submitErr.Error(), "SuperSecret") || strings.Contains(submitErr.Error(), "proxyuser") {
		t.Fatalf("SubmitOAuthCode leaked proxy credentials across 240-rune boundary: %v", submitErr)
	}

	// 3. ProbeAccountEgress failure redacts proxy credentials cleanly.
	if _, probeErr := am.ProbeAccountEgress("acct-b"); probeErr == nil {
		t.Fatal("expected ProbeAccountEgress to fail against closed loopback proxy 127.0.0.1:1")
	} else if strings.Contains(probeErr.Error(), "SuperSecret") {
		t.Fatalf("ProbeAccountEgress leaked proxy password: %v", probeErr)
	}
}
