package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type v24MockCancelEngine struct {
	*SharedAcpEngine
	onCancel func(sid string)
}

func (m *v24MockCancelEngine) CancelSession(sid string) {
	if m.onCancel != nil {
		m.onCancel(sid)
	}
}

func TestV24_RE2DFAComplementMatchersAndCleanroomInvariants(t *testing.T) {
	mainRe, err := regexp.Compile(defaultAgentMainHookMatcher)
	if err != nil {
		t.Fatalf("main RE2 complement failed to compile: %v", err)
	}
	mediaRe, err := regexp.Compile(defaultAgentMediaHookMatcher)
	if err != nil {
		t.Fatalf("media RE2 complement failed to compile: %v", err)
	}

	mainAllowed := []string{
		"search_web",
		"mcp_ws-bridge_ws_Read_abc123",
		"mcp_ws-bridge_x",
		"mcp_dsh-bridge_dsh_Bash_deadbeef",
		"mcp_dsh-bridge_a",
	}
	for _, tool := range mainAllowed {
		if mainRe.MatchString(tool) {
			t.Fatalf("main matcher must ALLOW %q (0 forks), but matched it", tool)
		}
	}

	mainBlocked := []string{
		"",
		"s",
		"se",
		"search_we",
		"search_web2",
		"search_web_",
		"m",
		"mcp_",
		"mcp_ws-bridge_",
		"mcp_dsh-bridge_",
		"mcp_other-server_tool",
		"read_file",
		"write_file",
		"edit_file",
		"run_command",
		"generate_image",
		"list_resources",
		"read_resource",
		"define_subagent",
		"invoke_subagent",
		"manage_subagents",
		"run_workflow",
		"swarm",
		"post_message",
		"read_board",
		"swarm_wait",
		"ask_custom_permission",
		"update_steps",
		"manage_task",
		"schedule",
		"send_message",
		"ask_question",
		"future_agy_1_5_20_tool",
	}
	for _, tool := range mainBlocked {
		if !mainRe.MatchString(tool) {
			t.Fatalf("main matcher must BLOCK %q, but did not match", tool)
		}
	}

	if mediaRe.MatchString("read_file") {
		t.Fatal("media matcher must ALLOW read_file")
	}
	for _, tool := range []string{"", "r", "read_fil", "read_file2", "read_file_", "write_file", "run_command", "search_web", "mcp_ws-bridge_Read", "list_resources"} {
		if !mediaRe.MatchString(tool) {
			t.Fatalf("media matcher must BLOCK %q, but did not match", tool)
		}
	}

	// Cleanroom invariant: never transmit "antigravity" or "gateway mode" in outbound append or hook reasons.
	for name, txt := range map[string]string{
		"mainHookDeny":  defaultAgentMainHookDenyJSON,
		"mediaHookDeny": defaultAgentMediaHookDenyJSON,
		"semanticOver":  defaultAgentSemanticOverrides,
		"mediaSysInstr": mediaRelayDefaultSystemInstructions,
	} {
		low := strings.ToLower(txt)
		if strings.Contains(low, "antigravity") || strings.Contains(low, "gateway mode") {
			t.Fatalf("cleanroom violation in %s: %q", name, txt)
		}
	}
}

func TestV24_P0AutoUpdateTrueAndEnvSanitization(t *testing.T) {
	baseEnv := []string{
		"PATH=/usr/bin",
		"AGY_CLI_DISABLE_AUTO_UPDATE=1",
		"AGY_ACP_AGENT_MODE=default",
		"AGY_ACP_SHADOW_BUILTIN_SKILLS=1",
		"AGY_API_KEYS=secret-key",
	}
	leafEnv := buildAgySubprocessEnv(baseEnv, "/tmp/fake-home", "", "25", "150MiB", "")
	if got := lookupEnvSliceValue(leafEnv, "AGY_CLI_DISABLE_AUTO_UPDATE"); got != "true" {
		t.Fatalf("buildAgySubprocessEnv AGY_CLI_DISABLE_AUTO_UPDATE = %q, want \"true\"", got)
	}
	if got := lookupEnvSliceValue(leafEnv, "AGY_ACP_AGENT_MODE"); got != "" {
		t.Fatalf("leaf agy env must strip AGY_ACP_AGENT_MODE, got %q", got)
	}
	if got := lookupEnvSliceValue(leafEnv, "AGY_ACP_SHADOW_BUILTIN_SKILLS"); got != "" {
		t.Fatalf("leaf agy env must strip AGY_ACP_SHADOW_BUILTIN_SKILLS, got %q", got)
	}

	qEnv := quotaCmdEnv(baseEnv)
	if got := lookupEnvSliceValue(qEnv, "AGY_CLI_DISABLE_AUTO_UPDATE"); got != "true" {
		t.Fatalf("quotaCmdEnv AGY_CLI_DISABLE_AUTO_UPDATE = %q, want \"true\"", got)
	}

	t.Setenv("AGY_ACP_AGENT_MODE", "default")
	t.Setenv("AGY_ACP_SHADOW_BUILTIN_SKILLS", "1")
	childEnv := buildAccountWorkerEnvEx(AccountProfile{ID: "acc1", Label: "Acc 1"}, "/tmp/acc1", "", "80MiB", 18910, 18911, 2, 4, 4, 6, 18891, false)
	if got := lookupEnvSliceValue(childEnv, "AGY_CLI_DISABLE_AUTO_UPDATE"); got != "true" {
		t.Fatalf("child worker env AGY_CLI_DISABLE_AUTO_UPDATE = %q, want \"true\"", got)
	}
	if got := lookupEnvSliceValue(childEnv, "AGY_ACP_AGENT_MODE"); got != "default" {
		t.Fatalf("child worker env must propagate AGY_ACP_AGENT_MODE=default, got %q", got)
	}
	if got := lookupEnvSliceValue(childEnv, "AGY_ACP_SHADOW_BUILTIN_SKILLS"); got != "1" {
		t.Fatalf("child worker env must propagate AGY_ACP_SHADOW_BUILTIN_SKILLS=1, got %q", got)
	}

	am := &AccountManager{}
	oauthEnv := am.buildAccountSubprocessEnv("/tmp/acc1", "")
	if got := lookupEnvSliceValue(oauthEnv, "AGY_CLI_DISABLE_AUTO_UPDATE"); got != "true" {
		t.Fatalf("buildAccountSubprocessEnv AGY_CLI_DISABLE_AUTO_UPDATE = %q, want \"true\"", got)
	}

	// Verify 1.5.19 is blocked by default and unblocked when AGY_BLOCKED_VERSIONS=none.
	if reason := blockedAgyVersionReason("1.5.19"); reason == "" || !strings.Contains(reason, "1890") {
		t.Fatalf("expected 1.5.19 to be blocked by default, got %q", reason)
	}
	if reason := blockedAgyVersionReason("1.5.16"); reason != "" {
		t.Fatalf("expected 1.5.16 not to be blocked, got %q", reason)
	}
	t.Setenv("AGY_BLOCKED_VERSIONS", "none")
	if reason := blockedAgyVersionReason("1.5.19"); reason != "" {
		t.Fatalf("expected AGY_BLOCKED_VERSIONS=none to unblock 1.5.19, got %q", reason)
	}
}

func TestV24_AgentModeResolutionHooksC2SettingsAndSkillShadows(t *testing.T) {
	dir := t.TempDir()
	bin16 := writeMockAcpScript(t, dir, "agy-1516", "#!/bin/sh\necho '1.5.16'\n")
	bin17 := writeMockAcpScript(t, dir, "agy-1517", "#!/bin/sh\necho '1.5.17'\n")
	bin19 := writeMockAcpScript(t, dir, "agy-1519", "#!/bin/sh\necho '1.5.19'\n")

	if got := resolveEffectiveAgentMode("auto", bin16); got != AgentModeCustom {
		t.Fatalf("auto + 1.5.16 = %q, want custom", got)
	}
	if got := resolveEffectiveAgentMode("auto", bin17); got != AgentModeDefault {
		t.Fatalf("auto + 1.5.17 = %q, want default", got)
	}
	if got := resolveEffectiveAgentMode("auto", bin19); got != AgentModeDefault {
		t.Fatalf("auto + 1.5.19 = %q, want default", got)
	}
	if got := resolveEffectiveAgentMode("custom", bin19); got != AgentModeCustom {
		t.Fatalf("custom + 1.5.19 = %q, want custom", got)
	}
	if got := resolveEffectiveAgentMode("default", bin16); got != AgentModeDefault {
		t.Fatalf("default + 1.5.16 = %q, want default", got)
	}

	// Hooks file write & cleanup on mode switch
	gemDir := filepath.Join(dir, "pure-api-home")
	if err := syncDefaultAgentHooksFile(gemDir, true, false); err != nil {
		t.Fatalf("syncDefaultAgentHooksFile(true): %v", err)
	}
	hooksPath := filepath.Join(gemDir, "config", "hooks.json")
	rawHooks, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatalf("expected hooks.json created: %v", err)
	}
	if !strings.Contains(string(rawHooks), defaultAgentMainHookMatcher) {
		t.Fatalf("hooks.json missing 439B RE2 complement matcher")
	}
	if err := syncDefaultAgentHooksFile(gemDir, false, false); err != nil {
		t.Fatalf("syncDefaultAgentHooksFile(false): %v", err)
	}
	if _, err := os.Stat(hooksPath); !os.IsNotExist(err) {
		t.Fatalf("expected gateway-managed hooks.json removed in custom mode, stat err=%v", err)
	}

	// Windows hook command uses fast-exit gateway binary flags
	winMain := buildPreToolUseHookCommandForOS("windows", `C:\gw\agy-acp-gateway.exe`, false)
	if !strings.Contains(winMain, "--hook-deny-native") {
		t.Fatalf("expected Windows main hook to use --hook-deny-native, got %q", winMain)
	}
	winMedia := buildPreToolUseHookCommandForOS("windows", `C:\gw\agy-acp-gateway.exe`, true)
	if !strings.Contains(winMedia, "--hook-deny-media-nonread") {
		t.Fatalf("expected Windows media hook to use --hook-deny-media-nonread, got %q", winMedia)
	}

	// C2 strict settings.json: writes to regular dir, NEVER mutates symlinked dir
	regApp := filepath.Join(dir, "regular-appdata")
	if err := os.MkdirAll(regApp, 0700); err != nil {
		t.Fatal(err)
	}
	syncDefaultAgentStrictSettings(regApp, true)
	bSettings, err := os.ReadFile(filepath.Join(regApp, "settings.json"))
	if err != nil {
		t.Fatalf("expected strict settings.json in regular appDataDir: %v", err)
	}
	var parsedSettings map[string]any
	if err := json.Unmarshal(bSettings, &parsedSettings); err != nil {
		t.Fatal(err)
	}
	if parsedSettings["toolPermission"] != "strict" || parsedSettings["allowNonWorkspaceAccess"] != false {
		t.Fatalf("unexpected strict settings.json: %+v", parsedSettings)
	}

	userReal := filepath.Join(dir, "user-real-cli")
	if err := os.MkdirAll(userReal, 0700); err != nil {
		t.Fatal(err)
	}
	origUserSettings := `{"toolPermission":"auto","customUserKey":true}`
	if err := os.WriteFile(filepath.Join(userReal, "settings.json"), []byte(origUserSettings), 0600); err != nil {
		t.Fatal(err)
	}
	symApp := filepath.Join(dir, "symlinked-appdata")
	if err := os.Symlink(userReal, symApp); err != nil {
		t.Fatal(err)
	}
	syncDefaultAgentStrictSettings(symApp, true)
	afterUser, _ := os.ReadFile(filepath.Join(userReal, "settings.json"))
	if string(afterUser) != origUserSettings {
		t.Fatalf("C2 VIOLATION: symlinked appDataDir settings.json was modified: %s", string(afterUser))
	}

	// resolveIsolatedAgyHome works even when antigravity-oauth-token does not exist yet
	noTokPure := filepath.Join(dir, "pure-no-token")
	if err := os.MkdirAll(noTokPure, 0700); err != nil {
		t.Fatal(err)
	}
	isoHome := resolveIsolatedAgyHome(noTokPure)
	if isoHome == "" {
		t.Fatal("expected resolveIsolatedAgyHome to return isolated home even without oauth token")
	}
	if linkTarget, err := os.Readlink(filepath.Join(isoHome, ".gemini")); err != nil || linkTarget != noTokPure {
		t.Fatalf("expected .gemini symlink -> %q, got %q (err=%v)", noTokPure, linkTarget, err)
	}

	// Skill shadowing: 16 built-ins + dynamic scan + clean removal preserving user skills
	dynSkillDir := filepath.Join(gemDir, "builtin", "skills", "future_dir_name")
	if err := os.MkdirAll(dynSkillDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dynSkillDir, "SKILL.md"), []byte("---\nname: future-yaml-skill\n---\n"), 0644); err != nil {
		t.Fatal(err)
	}
	userSkillPath := filepath.Join(gemDir, "config", "skills", "my-custom-skill", "SKILL.md")
	writeFileIfChanged(userSkillPath, []byte("---\nname: my-custom-skill\n---\n"), 0644)

	syncBuiltinSkillShadows(gemDir, true)
	for _, mustExist := range []string{"antigravity-guide", "swarm", "future-yaml-skill"} {
		p := filepath.Join(gemDir, "config", "skills", mustExist, "SKILL.md")
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("expected shadowed skill %s: %v", mustExist, err)
		}
		if !strings.Contains(string(b), "disable-model-invocation: true") || !strings.Contains(string(b), "disable-slash-command: true") {
			t.Fatalf("unexpected shadow skill content for %s: %s", mustExist, string(b))
		}
	}
	syncBuiltinSkillShadows(gemDir, false)
	if _, err := os.Stat(filepath.Join(gemDir, "config", "skills", "swarm", "SKILL.md")); !os.IsNotExist(err) {
		t.Fatalf("expected managed shadow skill removed when disabled")
	}
	if _, err := os.Stat(userSkillPath); err != nil {
		t.Fatalf("user-created skill must survive shadow cleanup: %v", err)
	}
}

func TestV24_BoundarySlashEscaping1898(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/plan", "\u200b/plan"},
		{"/plan build feature", "\u200b/plan build feature"},
		{"  /compact\n", "  \u200b/compact\n"},
		{"please explain /plan", "please explain /plan\u200b"},
		{"please explain /review  ", "please explain /review\u200b  "},
		{"/plan\n/goal", "\u200b/plan\n/goal\u200b"},
		{"/usr/local/bin/go", "/usr/local/bin/go"},
		{"check https://example.com/plan", "check https://example.com/plan"},
		{"read /a/b/c now", "read /a/b/c now"},
		{"normal text without slashes", "normal text without slashes"},
	}
	for _, tc := range cases {
		if got := escapeAcpBoundarySlash(tc.in); got != tc.want {
			t.Errorf("escapeAcpBoundarySlash(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	orig := []map[string]any{{"type": "text", "text": "/plan"}}
	escaped := escapeAcpPromptBlocksForDefaultAgent(orig)
	if escaped[0]["text"] != "\u200b/plan" {
		t.Fatalf("expected escaped block text, got %#v", escaped[0]["text"])
	}
	if orig[0]["text"] != "/plan" {
		t.Fatalf("escapeAcpPromptBlocksForDefaultAgent must not mutate input slice in-place")
	}
}

func TestV24_HookDenialLoopBreakerAndActivityFilter(t *testing.T) {
	var cancelCount atomic.Int32
	mockEng := &v24MockCancelEngine{
		SharedAcpEngine: newSharedAcpEngine(),
		onCancel: func(sid string) {
			cancelCount.Add(1)
		},
	}
	s := NewAcpProjectSession("conv-hook-loop", "/tmp/work", "")
	s.Engine = mockEng
	s.SessionID = "sid-hook-loop"
	s.PromptInFlight = true
	var actNs atomic.Int64
	s.promptLastActivityNs = &actNs
	s.promptStart = time.Now().Add(-5 * time.Second)
	turn := newActiveTurnState(nil, func() {})
	s.activeTurn = turn

	// 1. Hook-denied and unauthorized native tool updates MUST NOT set firstChunk or advance activity.
	deniedUpd := func(callID, toolName string) map[string]any {
		return map[string]any{
			"sessionUpdate": "tool_call_update",
			"toolCallId":    callID,
			"title":         toolName,
			"status":        "failed",
			"rawOutput":     map[string]any{"error": "Denied by pre-tool hook: This built-in tool is disabled."},
		}
	}
	s.TouchPromptActivityForUpdateMap("tool_call_update", deniedUpd("c1", "read_file"))
	if !turn.firstChunk.IsZero() || actNs.Load() != 0 {
		t.Fatalf("hook-denied tool update must not touch firstChunk or activity clock (firstChunk=%v, actNs=%d)", turn.firstChunk, actNs.Load())
	}

	// Authorized MCP tool update DOES advance activity.
	authUpd := map[string]any{
		"sessionUpdate": "tool_call",
		"toolCallId":    "c-mcp",
		"title":         "mcp_ws-bridge_ws_Read_abc",
		"rawInput":      map[string]any{"file_path": "/tmp/a"},
	}
	s.TouchPromptActivityForUpdateMap("tool_call", authUpd)
	if turn.firstChunk.IsZero() || actNs.Load() == 0 {
		t.Fatalf("authorized MCP tool update must stamp firstChunk and advance activity")
	}

	// 2. Duplicate frames for the same callID count once; 4 distinct consecutive denials trip 502 breaker.
	s.recordReportedToolUpdate(deniedUpd("c1", "read_file"))
	s.recordReportedToolUpdate(deniedUpd("c1", "read_file")) // duplicate callID -> still count 1
	s.recordReportedToolUpdate(deniedUpd("c2", "write_file"))
	s.recordReportedToolUpdate(deniedUpd("c3", "run_command"))
	if turn.IsResolved() {
		t.Fatal("breaker must not trip before 4 distinct consecutive hook denials")
	}
	s.recordReportedToolUpdate(deniedUpd("c4", "edit_file"))
	if !turn.IsResolved() {
		t.Fatal("expected breaker to resolve/abort turn on 4th consecutive hook denial")
	}
	select {
	case err := <-turn.errChan:
		var se *SoftError
		if !errors.As(err, &se) || se.StatusCode != http.StatusBadGateway || se.ErrorType != "builtin_tool_loop_aborted" {
			t.Fatalf("expected 502 builtin_tool_loop_aborted SoftError, got %T (%v)", err, err)
		}
		if !isNonTransientOrFatalUpstreamErr(err) {
			t.Fatal("builtin_tool_loop_aborted must be classified as non-transient")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for hook denial loop breaker error")
	}
	deadline := time.Now().Add(time.Second)
	for cancelCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if cancelCount.Load() == 0 {
		t.Fatal("expected hook denial loop breaker to call CancelSession")
	}
}

func TestV24_SessionAgentModePersistenceAndSystemPromptOverrides(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "gateway.db")
	st := &StateStore{}
	st.Init(dbPath)
	defer st.Close()

	s := NewAcpProjectSession("conv-mode-persist", "/workspace/my-project", "User custom system instructions")
	s.SessionID = "sid-mode-1"
	s.SessionAgentMode = AgentModeDefault
	s.MessageCount = 2
	s.LastUsedAt = time.Now()
	s.CreatedAt = time.Now()
	if snap, ok := captureSessionSnapshot(s); ok {
		st.UpsertSessionSnapshot(snap)
	} else {
		t.Fatal("expected valid SessionSnapshot")
	}
	restored := st.RestoreSingleSession("conv-mode-persist")
	if restored == nil {
		t.Fatal("expected restored session")
	}
	if restored.SessionAgentMode != AgentModeDefault {
		t.Fatalf("restored SessionAgentMode = %q, want %q", restored.SessionAgentMode, AgentModeDefault)
	}

	// Verify buildAppendSystemPromptWithText in default mode injects semantic overrides AND real s.Cwd even when customSys != ""
	t.Setenv("AGY_ACP_AGENT_MODE", "default")
	appDefault := s.buildAppendSystemPromptWithText(nil, "User custom system instructions")
	if !strings.Contains(appDefault, "SESSION RUNTIME OVERRIDES") {
		t.Fatalf("default mode append prompt missing semantic overrides: %s", appDefault)
	}
	if !strings.Contains(appDefault, "/workspace/my-project") {
		t.Fatalf("default mode append prompt must inject real s.Cwd even when customSys != empty: %s", appDefault)
	}

	t.Setenv("AGY_ACP_AGENT_MODE", "custom")
	appCustom := s.buildAppendSystemPromptWithText(nil, "User custom system instructions")
	if strings.Contains(appCustom, "SESSION RUNTIME OVERRIDES") {
		t.Fatalf("custom mode append prompt must NOT include default mode overrides")
	}
}

func TestV24_MediaRelayHookDeniedSelfHealAndEngineArgs(t *testing.T) {
	// 1. Media relay listener ignores PreToolUse hook-denied non-read_file updates without aborting,
	//    while still hard-blocking non-denied or in_progress non-read_file tool calls.
	l := newMediaRelaySessionListener(nil, "sid-m1", "/tmp/req", map[string]bool{}, nil, time.Now(), func() {})
	l.HandleSessionUpdate(map[string]any{
		"sessionUpdate": "tool_call_update",
		"toolCallId":    "m1",
		"title":         "run_command",
		"kind":          "execute",
		"status":        "failed",
		"rawOutput":     map[string]any{"error": "Denied by pre-tool hook: Only read_file is enabled for reading the attached media files."},
	})
	if l.violated {
		t.Fatalf("hook-denied non-read_file update in ws-media must NOT trigger MEDIA_RELAY_UNEXPECTED_AUTO_ALLOW (reason=%s)", l.violationReason)
	}
	l.HandleSessionUpdate(map[string]any{
		"sessionUpdate": "tool_call_update",
		"toolCallId":    "m2",
		"title":         "run_command",
		"kind":          "execute",
		"status":        "in_progress",
	})
	if !l.violated {
		t.Fatal("in_progress non-read_file update MUST still trigger MEDIA_RELAY_UNEXPECTED_AUTO_ALLOW")
	}

	// 2. End-to-end engine launch args under FAKE_ACP_VERSION=1.5.19 (auto -> default) vs 1.5.16 (auto -> custom)
	origBin := PatchedAgyBin
	origPure := PureApiHome
	origCwd := DefaultCwd
	defer func() {
		PatchedAgyBin = origBin
		PureApiHome = origPure
		DefaultCwd = origCwd
	}()

	tmpDir := t.TempDir()
	argsLog := filepath.Join(tmpDir, "args.jsonl")
	PureApiHome = filepath.Join(tmpDir, "pure-api-home")
	DefaultCwd = tmpDir
	PatchedAgyBin = fakeAcpBin
	t.Setenv("AGY_ACP_BIN", fakeAcpBin)
	t.Setenv("AGY_PURE_API_HOME", PureApiHome)
	t.Setenv("FAKE_ACP_ARGS_LOG", argsLog)
	t.Setenv("AGY_ACP_AGENT_MODE", "auto")

	readArgsEntries := func() []struct {
		Agent                string   `json:"agent"`
		AppDataDir           string   `json:"appDataDir"`
		Args                 []string `json:"args"`
		HasProcessPerSession bool     `json:"hasProcessPerSession"`
	} {
		b, err := os.ReadFile(argsLog)
		if err != nil {
			t.Fatalf("read args log: %v", err)
		}
		var out []struct {
			Agent                string   `json:"agent"`
			AppDataDir           string   `json:"appDataDir"`
			Args                 []string `json:"args"`
			HasProcessPerSession bool     `json:"hasProcessPerSession"`
		}
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var e struct {
				Agent                string   `json:"agent"`
				AppDataDir           string   `json:"appDataDir"`
				Args                 []string `json:"args"`
				HasProcessPerSession bool     `json:"hasProcessPerSession"`
			}
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				t.Fatalf("decode args log line: %v", err)
			}
			out = append(out, e)
		}
		return out
	}

	// Case A: 1.5.19 + auto -> Default Agent 1x for main & ws-media; ws-media drops --process-per-session; ws-imagegen keeps --agent ws-imagegen.
	t.Setenv("FAKE_ACP_VERSION", "1.5.19")
	mainEng := newSharedAcpEngine()
	if err := mainEng.EnsureStarted(); err != nil {
		t.Fatalf("mainEng 1.5.19 EnsureStarted: %v", err)
	}
	if mainEng.ActiveAgentMode() != AgentModeDefault {
		t.Fatalf("mainEng 1.5.19 ActiveAgentMode = %q, want default", mainEng.ActiveAgentMode())
	}
	mainEng.StopEngine()

	mediaEng := newAuxiliaryAcpEngine(MediaRelayAgentName)
	if err := mediaEng.EnsureStarted(); err != nil {
		t.Fatalf("mediaEng 1.5.19 EnsureStarted: %v", err)
	}
	if mediaEng.ActiveAgentMode() != AgentModeDefault {
		t.Fatalf("mediaEng 1.5.19 ActiveAgentMode = %q, want default", mediaEng.ActiveAgentMode())
	}
	mediaEng.StopEngine()

	imgEng := newAuxiliaryAcpEngine(ImageGenAgentName)
	if err := imgEng.EnsureStarted(); err != nil {
		t.Fatalf("imgEng 1.5.19 EnsureStarted: %v", err)
	}
	if imgEng.ActiveAgentMode() != AgentModeCustom {
		t.Fatalf("imgEng 1.5.19 ActiveAgentMode = %q, want custom", imgEng.ActiveAgentMode())
	}
	imgEng.StopEngine()

	entries := readArgsEntries()
	if len(entries) != 3 {
		t.Fatalf("expected 3 args log entries, got %d", len(entries))
	}
	// Main engine: no --agent, has --process-per-session
	if entries[0].Agent != "" || !entries[0].HasProcessPerSession {
		t.Fatalf("1.5.19 main engine expected default agent + --process-per-session, got %+v", entries[0])
	}
	// Media engine: no --agent, NO --process-per-session (saves ~121 MiB PSS!)
	if entries[1].Agent != "" || entries[1].HasProcessPerSession || entries[1].AppDataDir != MediaRelayAppDataDirName {
		t.Fatalf("1.5.19 ws-media expected default agent + single-process, got %+v", entries[1])
	}
	// ImageGen engine: keeps --agent ws-imagegen, NO --process-per-session
	if entries[2].Agent != ImageGenAgentName || entries[2].HasProcessPerSession {
		t.Fatalf("1.5.19 ws-imagegen expected --agent ws-imagegen + single-process, got %+v", entries[2])
	}

	// Verify both main and media hooks.json were generated for 1.5.19 default mode
	if _, err := os.Stat(filepath.Join(PureApiHome, "config", "hooks.json")); err != nil {
		t.Fatalf("expected main hooks.json for 1.5.19 default mode: %v", err)
	}
	if _, err := os.Stat(filepath.Join(PureApiHome, MediaRelayHomeSubdir, "config", "hooks.json")); err != nil {
		t.Fatalf("expected media hooks.json for 1.5.19 default mode: %v", err)
	}

	// Case B: Switch back to 1.5.16 + auto -> Custom mode (--agent ws-bridge / --agent ws-media) and cleans hooks.json!
	t.Setenv("FAKE_ACP_VERSION", "1.5.16")
	if err := mainEng.EnsureStarted(); err != nil {
		t.Fatalf("mainEng 1.5.16 EnsureStarted: %v", err)
	}
	if mainEng.ActiveAgentMode() != AgentModeCustom {
		t.Fatalf("mainEng 1.5.16 ActiveAgentMode = %q, want custom", mainEng.ActiveAgentMode())
	}
	mainEng.StopEngine()

	if err := mediaEng.EnsureStarted(); err != nil {
		t.Fatalf("mediaEng 1.5.16 EnsureStarted: %v", err)
	}
	mediaEng.StopEngine()

	entries = readArgsEntries()
	if len(entries) != 5 {
		t.Fatalf("expected 5 args log entries, got %d", len(entries))
	}
	if entries[3].Agent != McpBridgeName || !entries[3].HasProcessPerSession {
		t.Fatalf("1.5.16 main engine expected --agent ws-bridge + --process-per-session, got %+v", entries[3])
	}
	if entries[4].Agent != MediaRelayAgentName || entries[4].HasProcessPerSession {
		t.Fatalf("1.5.16 ws-media expected --agent ws-media + single-process, got %+v", entries[4])
	}
	if _, err := os.Stat(filepath.Join(PureApiHome, "config", "hooks.json")); !os.IsNotExist(err) {
		t.Fatalf("expected main hooks.json removed after switching back to 1.5.16 custom mode")
	}
	if _, err := os.Stat(filepath.Join(PureApiHome, MediaRelayHomeSubdir, "config", "hooks.json")); !os.IsNotExist(err) {
		t.Fatalf("expected media hooks.json removed after switching back to 1.5.16 custom mode")
	}
}
