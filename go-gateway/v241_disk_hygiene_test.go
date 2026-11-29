package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	gwcfg "agy-acp-gateway-go/internal/config"
)

func setupV241DiskTestEnv(t *testing.T) (tmp, pureHome, appRoot, convDir, brainDir, annDir, impDir, logDir string) {
	t.Helper()
	prevDB := GatewayStateDB
	prevKeep := ConvKeepDays
	prevMaxMB := ConvMaxMB
	prevLogKeep := AcpLogKeepDays
	prevLogMax := AcpLogMaxMB
	t.Cleanup(func() {
		ConvKeepDays = prevKeep
		ConvMaxMB = prevMaxMB
		AcpLogKeepDays = prevLogKeep
		AcpLogMaxMB = prevLogMax
		initConfig()
		InitGlobalStore(prevDB)
	})

	tmp = t.TempDir()
	pureHome = filepath.Join(tmp, "pure-home")
	appRoot = filepath.Join(pureHome, "antigravity-cli")
	convDir = filepath.Join(appRoot, "conversations")
	brainDir = filepath.Join(appRoot, "brain")
	annDir = filepath.Join(appRoot, "annotations")
	impDir = filepath.Join(appRoot, "implicit")
	logDir = filepath.Join(appRoot, "log")
	for _, d := range []string{convDir, brainDir, annDir, impDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("AGY_PURE_API_HOME", pureHome)
	t.Setenv("AGY_APPDATA_LINK", "")
	t.Setenv("AGY_CONV_DIR", "")
	t.Setenv("AGY_APP_CONV_DIR", "off")
	t.Setenv("AGY_STATE_DB", filepath.Join(tmp, "gateway.db"))
	t.Setenv("AGY_GW_LOG", filepath.Join(tmp, "gateway.log"))
	t.Setenv("AGY_CONV_KEEP_DAYS", "0")
	t.Setenv("AGY_CONV_MAX_MB", "0")
	t.Setenv("AGY_ACP_LOG_KEEP_DAYS", "0")
	t.Setenv("AGY_ACP_LOG_MAX_MB", "0")
	initConfig()
	InitGlobalStore(GatewayStateDB)
	return
}

func writeSizedFileWithMtime(t *testing.T, path string, size int, mt time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	buf := bytes.Repeat([]byte("a"), size)
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mt, mt); err != nil {
		t.Fatal(err)
	}
}

func TestV241DiskConvMaxMBTwoPhaseEvictionWatermarkAndHotFloor(t *testing.T) {
	_, _, _, convDir, brainDir, annDir, _, _ := setupV241DiskTestEnv(t)

	// Verify snapshot default is 0 when unset and parses AGY_CONV_MAX_MB cleanly.
	if gwcfg.Current().ConvMaxMB != 0 || ConvMaxMB != 0 {
		t.Fatalf("expected default ConvMaxMB=0, got snap=%d global=%d", gwcfg.Current().ConvMaxMB, ConvMaxMB)
	}
	t.Setenv("AGY_CONV_KEEP_DAYS", "4")
	t.Setenv("AGY_CONV_MAX_MB", "2")
	initConfig()
	if gwcfg.Current().ConvMaxMB != 2 || ConvMaxMB != 2 || ConvKeepDays != 4 {
		t.Fatalf("unexpected ConvMaxMB/ConvKeepDays after initConfig: maxMB=%d keepDays=%d", ConvMaxMB, ConvKeepDays)
	}

	gs := NewGatewayServer()
	t.Cleanup(gs.Close)

	now := time.Now().Truncate(time.Second)
	sidAgeExpired := "10000000-0000-4000-8000-000000000001"
	sidOld1 := "10000000-0000-4000-8000-000000000002"
	sidOld2 := "10000000-0000-4000-8000-000000000003"
	sidKeep90 := "10000000-0000-4000-8000-000000000004"
	sidHot := "10000000-0000-4000-8000-000000000005"

	for _, sid := range []string{sidAgeExpired, sidOld1, sidOld2, sidKeep90, sidHot} {
		RegisterGatewaySessionID(sid)
	}
	GlobalStore.Flush()

	// Phase 1 target (>4d): 300 KiB
	writeSizedFileWithMtime(t, filepath.Join(convDir, sidAgeExpired+".pb"), 300*1024, now.Add(-6*24*time.Hour))

	// Phase 2 targets (remaining = 700 + 700 + 500 + 400 = 2300 KiB > 2048 KiB; 90% watermark = ~1843 KiB):
	// Evicting sidOld1 (700 KiB -> 1600 KiB <= 1843 KiB) brings usage below the 90% watermark,
	// so sidOld2 and sidKeep90 stay intact!
	mtOld1 := now.Add(-30 * time.Hour)
	writeSizedFileWithMtime(t, filepath.Join(convDir, sidOld1+".pb"), 200*1024, mtOld1)
	writeSizedFileWithMtime(t, filepath.Join(brainDir, sidOld1, "img.png"), 350*1024, mtOld1)
	_ = os.Chtimes(filepath.Join(brainDir, sidOld1), mtOld1, mtOld1)
	writeSizedFileWithMtime(t, filepath.Join(annDir, sidOld1+".pb"), 150*1024, mtOld1)

	mtOld2 := now.Add(-20 * time.Hour)
	writeSizedFileWithMtime(t, filepath.Join(convDir, sidOld2+".pb"), 400*1024, mtOld2)
	writeSizedFileWithMtime(t, filepath.Join(brainDir, sidOld2, "out.bin"), 300*1024, mtOld2)
	_ = os.Chtimes(filepath.Join(brainDir, sidOld2), mtOld2, mtOld2)

	mtKeep := now.Add(-10 * time.Hour)
	writeSizedFileWithMtime(t, filepath.Join(convDir, sidKeep90+".pb"), 500*1024, mtKeep)

	mtHot := now.Add(-45 * time.Minute)
	writeSizedFileWithMtime(t, filepath.Join(convDir, sidHot+".pb"), 400*1024, mtHot)

	cleaned := gs.CleanupExpiredConversations(now)
	if cleaned != 2 {
		t.Fatalf("expected 2 bundles cleaned (1 by age + 1 by size to <=90%% watermark), got %d", cleaned)
	}
	for _, gone := range []string{sidAgeExpired, sidOld1} {
		if _, err := os.Stat(filepath.Join(convDir, gone+".pb")); !os.IsNotExist(err) {
			t.Fatalf("expected %s .pb evicted, err=%v", gone, err)
		}
	}
	if _, err := os.Stat(filepath.Join(brainDir, sidOld1)); !os.IsNotExist(err) {
		t.Fatalf("expected %s brain dir evicted, err=%v", sidOld1, err)
	}
	if _, err := os.Stat(filepath.Join(annDir, sidOld1+".pb")); !os.IsNotExist(err) {
		t.Fatalf("expected %s annotation evicted, err=%v", sidOld1, err)
	}
	for _, kept := range []string{sidOld2, sidKeep90, sidHot} {
		if _, err := os.Stat(filepath.Join(convDir, kept+".pb")); err != nil {
			t.Fatalf("expected %s .pb retained under 90%% watermark, err=%v", kept, err)
		}
	}

	// Now add a 2.5 MiB hot session (<2h old): total exceeds 2 MiB, so sidOld2 and sidKeep90 (>2h)
	// are evicted, while BOTH <2h hot sessions MUST survive!
	sidHotHuge := "10000000-0000-4000-8000-000000000006"
	RegisterGatewaySessionID(sidHotHuge)
	writeSizedFileWithMtime(t, filepath.Join(convDir, sidHotHuge+".pb"), 2560*1024, now.Add(-20*time.Minute))

	cleaned2 := gs.CleanupExpiredConversations(now)
	if cleaned2 != 2 {
		t.Fatalf("expected 2 older (>2h) sessions evicted while preserving <2h hot sessions, got %d", cleaned2)
	}
	for _, hotSid := range []string{sidHot, sidHotHuge} {
		if _, err := os.Stat(filepath.Join(convDir, hotSid+".pb")); err != nil {
			t.Fatalf("hot (<2h) session %s MUST NEVER be evicted by ConvMaxMB: %v", hotSid, err)
		}
	}
}

func TestV241DiskOrphanBrainAnnotationsSandboxVsSymlinkHost(t *testing.T) {
	tmp, _, appRoot, _, brainDir, annDir, impDir, _ := setupV241DiskTestEnv(t)
	if !isDedicatedSandboxAppRoot(appRoot) {
		t.Fatal("expected dedicated sandbox appRoot to be true")
	}

	t.Setenv("AGY_CONV_KEEP_DAYS", "3")
	initConfig()
	gs := NewGatewayServer()
	t.Cleanup(gs.Close)

	now := time.Now().Truncate(time.Second)
	oldMt := now.Add(-5 * 24 * time.Hour)

	// 1. Registered orphan brain/<sid> (zero .pb/.db) + nested symlink pointing outside + annotations + implicit.
	sidOrphanKnown := "20000000-0000-4000-8000-000000000001"
	RegisterGatewaySessionID(sidOrphanKnown)
	outsideKeep := filepath.Join(tmp, "outside-precious")
	writeSizedFileWithMtime(t, filepath.Join(outsideKeep, "secret.txt"), 64, oldMt)

	knownBrain := filepath.Join(brainDir, sidOrphanKnown)
	writeSizedFileWithMtime(t, filepath.Join(knownBrain, "nested", "step.json"), 128, oldMt)
	if err := os.Symlink(outsideKeep, filepath.Join(knownBrain, "ext-link")); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(filepath.Join(knownBrain, "nested"), oldMt, oldMt)
	_ = os.Chtimes(knownBrain, oldMt, oldMt)
	writeSizedFileWithMtime(t, filepath.Join(annDir, sidOrphanKnown+".pb"), 64, oldMt)
	writeSizedFileWithMtime(t, filepath.Join(impDir, sidOrphanKnown+".pb"), 64, oldMt)

	// 2. Unrecorded orphan UUID in dedicated sandbox (> max(cutoff, 24h)) -> reclaimed!
	sidUnrecordedOld := "20000000-0000-4000-8000-000000000002"
	unrecBrain := filepath.Join(brainDir, sidUnrecordedOld)
	writeSizedFileWithMtime(t, filepath.Join(unrecBrain, "orphan.bin"), 256, oldMt)
	_ = os.Chtimes(unrecBrain, oldMt, oldMt)

	// 3. Unrecorded orphan UUID < 24h (e.g. 12h old) -> protected even under ConvMaxMB!
	sidUnrecorded12h := "20000000-0000-4000-8000-000000000003"
	mt12h := now.Add(-12 * time.Hour)
	unrec12hBrain := filepath.Join(brainDir, sidUnrecorded12h)
	writeSizedFileWithMtime(t, filepath.Join(unrec12hBrain, "recent.bin"), 1500*1024, mt12h)
	_ = os.Chtimes(unrec12hBrain, mt12h, mt12h)

	t.Setenv("AGY_CONV_MAX_MB", "1")
	initConfig()

	if got := gs.CleanupExpiredConversations(now); got != 2 {
		t.Fatalf("expected 2 orphan bundles cleaned in dedicated sandbox, got %d", got)
	}
	if _, err := os.Stat(knownBrain); !os.IsNotExist(err) {
		t.Fatalf("expected known orphan brain removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(annDir, sidOrphanKnown+".pb")); !os.IsNotExist(err) {
		t.Fatal("expected known annotation removed")
	}
	if _, err := os.Stat(filepath.Join(impDir, sidOrphanKnown+".pb")); !os.IsNotExist(err) {
		t.Fatal("expected known implicit artifact removed")
	}
	if _, err := os.Stat(filepath.Join(outsideKeep, "secret.txt")); err != nil {
		t.Fatalf("removeTreeNoFollow MUST NOT delete target of nested symlink: %v", err)
	}
	if _, err := os.Stat(unrecBrain); !os.IsNotExist(err) {
		t.Fatalf("expected >24h unrecorded sandbox orphan brain removed, err=%v", err)
	}
	if _, err := os.Stat(unrec12hBrain); err != nil {
		t.Fatalf("expected <24h unrecorded sandbox orphan brain preserved, err=%v", err)
	}

	// 4. Symlinked local dev host (AGY_APPDATA_LINK): unrecorded UUID MUST stay 100% untouched!
	devHostCli := filepath.Join(tmp, "dev-host-appdata")
	for _, sub := range []string{"conversations", "brain", "annotations"} {
		if err := os.MkdirAll(filepath.Join(devHostCli, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	symPure := filepath.Join(tmp, "sym-pure")
	if err := os.MkdirAll(symPure, 0o700); err != nil {
		t.Fatal(err)
	}
	symAppRoot := filepath.Join(symPure, "antigravity-cli")
	if err := os.Symlink(devHostCli, symAppRoot); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGY_PURE_API_HOME", symPure)
	t.Setenv("AGY_APPDATA_LINK", devHostCli)
	t.Setenv("AGY_CONV_KEEP_DAYS", "3")
	t.Setenv("AGY_CONV_MAX_MB", "0")
	initConfig()

	if isDedicatedSandboxAppRoot(symAppRoot) {
		t.Fatal("symlinked dev host appRoot must NOT be treated as dedicated sandbox")
	}
	sidDevForeign := "20000000-0000-4000-8000-000000000099"
	writeSizedFileWithMtime(t, filepath.Join(devHostCli, "conversations", sidDevForeign+".pb"), 256, oldMt)
	devForeignBrain := filepath.Join(devHostCli, "brain", sidDevForeign)
	writeSizedFileWithMtime(t, filepath.Join(devForeignBrain, "keep.txt"), 128, oldMt)
	_ = os.Chtimes(devForeignBrain, oldMt, oldMt)

	if got := gs.CleanupExpiredConversations(now); got != 0 {
		t.Fatalf("expected 0 unrecorded conversations cleaned on symlinked dev host, got %d", got)
	}
	if _, err := os.Stat(filepath.Join(devHostCli, "conversations", sidDevForeign+".pb")); err != nil {
		t.Fatalf("foreign dev-host .pb must be preserved: %v", err)
	}
	if _, err := os.Stat(filepath.Join(devForeignBrain, "keep.txt")); err != nil {
		t.Fatalf("foreign dev-host brain must be preserved: %v", err)
	}
}

func TestV241DiskKnownGatewaySidCoalescedEnqueueAndFlush(t *testing.T) {
	tmp, _, _, _, _, _, _, _ := setupV241DiskTestEnv(t)
	dbPath := filepath.Join(tmp, "coalesce-sids.db")
	InitGlobalStore(dbPath)

	const total = 40
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sid := fmt.Sprintf("30000000-0000-4000-8000-%012d", idx)
			RegisterGatewaySessionID(sid)
		}(i)
	}
	wg.Wait()
	GlobalStore.Flush()

	// Verify durability in a fresh StateStore instance (simulating gateway restart before any Turn/Snapshot).
	verifyStore := &StateStore{}
	verifyStore.Init(dbPath)
	t.Cleanup(verifyStore.Close)

	loaded := make(map[string]bool)
	verifyStore.LoadKnownGatewaySids(loaded)
	for i := 0; i < total; i++ {
		sid := fmt.Sprintf("30000000-0000-4000-8000-%012d", i)
		if !loaded[sid] {
			t.Fatalf("expected EnqueueKnownGatewaySid + Flush to persist %s into known_gateway_sids", sid)
		}
	}
}

func TestV241DiskHoistedSyncCorruptDBUnwedgeAndCleaningSidsTOCTOU(t *testing.T) {
	_, _, _, convDir, _, _, _, _ := setupV241DiskTestEnv(t)
	t.Setenv("AGY_CONV_KEEP_DAYS", "3")
	t.Setenv("AGY_CONV_MAX_MB", "1")
	initConfig()

	gs := NewGatewayServer()
	t.Cleanup(gs.Close)

	now := time.Now().Truncate(time.Second)
	oldMt := now.Add(-4 * 24 * time.Hour)

	// 1a. Corrupt >24h DB (invalid header, >=100 bytes) -> unwedged and unlinked.
	sidCorruptHdr := "40000000-0000-4000-8000-000000000001"
	RegisterGatewaySessionID(sidCorruptHdr)
	writeSizedFileWithMtime(t, filepath.Join(convDir, sidCorruptHdr+".db"), 512, oldMt)

	// 1b. Corrupt >24h DB (valid 100B SQLite magic header, corrupt page body) -> unwedged and unlinked.
	sidCorruptBtree := "40000000-0000-4000-8000-000000000002"
	RegisterGatewaySessionID(sidCorruptBtree)
	validDB := filepath.Join(convDir, sidCorruptBtree+".db")
	sdb, err := sql.Open("sqlite", validDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sdb.Exec(`CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, metadata BLOB, step_payload BLOB)`); err != nil {
		_ = sdb.Close()
		t.Fatal(err)
	}
	_ = sdb.Close()
	rawDB, err := os.ReadFile(validDB)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt everything after the 100-byte header so SQLite schema/B-tree cannot be parsed.
	for i := 100; i < len(rawDB); i++ {
		rawDB[i] = 0xFF
	}
	if err := os.WriteFile(validDB, rawDB, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(validDB, oldMt, oldMt)

	// 1c. Recent (<24h, e.g. 3h old) unreadable DB under ConvMaxMB pressure -> MUST NOT be treated as >24h corrupt!
	sidRecentUnreadable := "40000000-0000-4000-8000-000000000003"
	RegisterGatewaySessionID(sidRecentUnreadable)
	writeSizedFileWithMtime(t, filepath.Join(convDir, sidRecentUnreadable+".db"), 1200*1024, now.Add(-3*time.Hour))

	GlobalStore.Flush()

	if got := gs.CleanupExpiredConversations(now); got != 2 {
		t.Fatalf("expected 2 >24h corrupt DBs unwedged while keeping 3h unadvanced DB, got %d", got)
	}
	for _, gone := range []string{sidCorruptHdr, sidCorruptBtree} {
		if _, err := os.Stat(filepath.Join(convDir, gone+".db")); !os.IsNotExist(err) {
			t.Fatalf("expected >24h corrupt DB %s unlinked, err=%v", gone, err)
		}
	}
	if _, err := os.Stat(filepath.Join(convDir, sidRecentUnreadable+".db")); err != nil {
		t.Fatalf("expected <24h unadvanced DB preserved, err=%v", err)
	}

	// 2. TOCTOU fence: gs.cleaningSids rejects/clears HibernatedSessionID + HibernatedParkedCalls in attachRestoredSessionLocked,
	//    and ClearCleanedConversationSid clears BOTH agy_session_id and hibernated_parked_json in SQLite.
	sidFence := "40000000-0000-4000-8000-000000000004"
	convKey := "sid:fence-conv:u:1"
	parkedSess := NewAcpProjectSession(convKey, DefaultCwd, "sys")
	parkedSess.HibernatedSessionID = sidFence
	parkedSess.MessageCount = 4
	parkedSess.HibernatedParkedCallIDs = map[string]bool{"acp_0123456789abcdef0123456789abcdef": true}
	parkedSess.HibernatedParkedCalls = map[string]HibernatedCallMeta{
		"acp_0123456789abcdef0123456789abcdef": {Seq: 1, ToolName: "Bash"},
	}
	GlobalStore.UpsertSession(parkedSess)
	GlobalStore.Flush()

	preCleanupRestored := GlobalStore.RestoreSingleSession(convKey)
	if preCleanupRestored == nil || preCleanupRestored.HibernatedSessionID != sidFence || len(preCleanupRestored.HibernatedParkedCalls) != 1 {
		t.Fatalf("expected pre-cleanup session snapshot with HibernatedSessionID and HibernatedParkedCalls, got %+v", preCleanupRestored)
	}

	gs.mu.Lock()
	gs.cleaningSids[sidFence] = true
	attached := gs.attachRestoredSessionLocked(preCleanupRestored)
	delete(gs.cleaningSids, sidFence)
	gs.mu.Unlock()

	if attached != nil {
		t.Fatalf("expected attachRestoredSessionLocked to reject mid-cleanup SID, got %+v", attached)
	}
	if preCleanupRestored.HibernatedSessionID != "" || len(preCleanupRestored.HibernatedParkedCalls) != 0 || len(preCleanupRestored.HibernatedParkedCallIDs) != 0 {
		t.Fatalf("expected HibernatedSessionID and HibernatedParkedCalls cleared on rejected restore: sid=%q calls=%+v",
			preCleanupRestored.HibernatedSessionID, preCleanupRestored.HibernatedParkedCalls)
	}

	GlobalStore.ClearCleanedConversationSid(sidFence)
	if afterCleanRestored := GlobalStore.RestoreSingleSession(convKey); afterCleanRestored != nil {
		t.Fatalf("expected RestoreSingleSession to return nil after ClearCleanedConversationSid, got %+v", afterCleanRestored)
	}
	GlobalStore.mu.Lock()
	var gotSid, gotParkedJSON string
	scanErr := GlobalStore.db.QueryRow(`SELECT agy_session_id, hibernated_parked_json FROM conversations WHERE conv_key = ?`, convKey).Scan(&gotSid, &gotParkedJSON)
	GlobalStore.mu.Unlock()
	if scanErr != nil || gotSid != "" || gotParkedJSON != "" {
		t.Fatalf("expected ClearCleanedConversationSid to clear agy_session_id and hibernated_parked_json, err=%v sid=%q parked=%q", scanErr, gotSid, gotParkedJSON)
	}
}

func TestV241DiskAsyncSingleFlightReaperCleanupAndCleanClose(t *testing.T) {
	_, _, _, convDir, _, _, _, _ := setupV241DiskTestEnv(t)
	t.Setenv("AGY_CONV_KEEP_DAYS", "3")
	initConfig()

	now := time.Now().Truncate(time.Second)
	for i := 0; i < 12; i++ {
		sid := fmt.Sprintf("50000000-0000-4000-8000-%012d", i)
		RegisterGatewaySessionID(sid)
		writeSizedFileWithMtime(t, filepath.Join(convDir, sid+".pb"), 256, now.Add(-5*24*time.Hour))
	}
	GlobalStore.Flush()

	gs := NewGatewayServer()
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = gs.triggerAsyncDiskCleanup(now)
			gs.reapIdleWorkers()
		}()
	}
	wg.Wait()
	gs.Close()

	// After Close(), background cleanup WaitGroup has drained cleanly.
	if gs.cleanupRunning.Load() {
		t.Fatal("expected cleanupRunning=false after gs.Close()")
	}
	if gs.triggerAsyncDiskCleanup(now) {
		t.Fatal("triggerAsyncDiskCleanup must return false after gs.Close()")
	}
}

func TestV241DiskExpandedAcpLogsServerCliAndAuxHomes(t *testing.T) {
	_, pureHome, appRoot, _, _, _, _, logDir := setupV241DiskTestEnv(t)
	usageLogDir := filepath.Join(pureHome, UsageAppDataDirName, "log")
	imgLogDir := filepath.Join(pureHome, ImageGenAppDataDirName, "log")
	mediaLogDir := filepath.Join(pureHome, MediaRelayHomeSubdir, MediaRelayAppDataDirName, "log")
	for _, d := range []string{usageLogDir, imgLogDir, mediaLogDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("AGY_ACP_LOG_KEEP_DAYS", "5")
	t.Setenv("AGY_ACP_LOG_MAX_MB", "1")
	initConfig()

	gs := NewGatewayServer()
	t.Cleanup(gs.Close)

	now := time.Now().Truncate(time.Second)
	mtAgeExpired := now.Add(-7 * 24 * time.Hour)
	mtSizeOld := now.Add(-48 * time.Hour)
	mtSizeMid := now.Add(-36 * time.Hour)
	mtFresh := now.Add(-4 * time.Hour)

	// Age-expired (>5d): acp-server + cli with pid suffix across main & aux dirs.
	serverOld := filepath.Join(logDir, "acp-server-20261110_010203-1001.log")
	usageCliOld := filepath.Join(usageLogDir, "cli-20261110_010203-1002.log")
	writeSizedFileWithMtime(t, serverOld, 1024, mtAgeExpired)
	writeSizedFileWithMtime(t, usageCliOld, 1024, mtAgeExpired)

	// Active cli.log symlink target in dedicated sandbox: >5d old, MUST be protected!
	protectedCli := filepath.Join(logDir, "cli-20261108_010203-1003.log")
	writeSizedFileWithMtime(t, protectedCli, 64*1024, mtAgeExpired)
	if err := os.Symlink(filepath.Join("log", filepath.Base(protectedCli)), filepath.Join(appRoot, "cli.log")); err != nil {
		t.Fatal(err)
	}

	// Size-budget (>1 MiB across remaining logs, with >=24h protection floor):
	imgSizeEvict := filepath.Join(imgLogDir, "acp-worker-20261120_010203-2001.log")
	mediaSizeKeep := filepath.Join(mediaLogDir, "cli-20261121_010203.log")
	freshProtected := filepath.Join(mediaLogDir, "acp-server-20261128_010203-2003.log")
	writeSizedFileWithMtime(t, imgSizeEvict, 600*1024, mtSizeOld)
	writeSizedFileWithMtime(t, mediaSizeKeep, 500*1024, mtSizeMid)
	writeSizedFileWithMtime(t, freshProtected, 300*1024, mtFresh)

	cleaned := gs.CleanupExpiredAcpLogs(now)
	if cleaned != 3 {
		t.Fatalf("expected 3 logs cleaned (2 by age + 1 oldest >24h by 1MiB cap across aux dirs), got %d", cleaned)
	}
	for _, gone := range []string{serverOld, usageCliOld, imgSizeEvict} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s deleted, err=%v", gone, err)
		}
	}
	for _, kept := range []string{protectedCli, mediaSizeKeep, freshProtected} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("expected %s preserved, err=%v", kept, err)
		}
	}
}
