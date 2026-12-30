package server

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestTaskNotifyIntelligenceRespectsLifecycleAndDeduplicates(t *testing.T) {
	running := &Task{
		ID:     "100",
		Status: "running",
		notify: make(chan struct{}, 1),
	}

	ev1 := agent.TriggerEvent{
		IntentID:       12,
		IntelligenceID: 50,
		IntelKind:      "credential",
		IntelTitle:     "Admin API Key",
		IntelStatus:    "unverified",
	}
	if !running.NotifyIntelligence(ev1) {
		t.Fatal("expected running task to accept intelligence trigger")
	}
	select {
	case <-running.notify:
	default:
		t.Fatal("expected Notify channel signal on running task")
	}
	// Duplicate pending event for the same (ID, status, detail) is coalesced.
	if running.NotifyIntelligence(ev1) {
		t.Fatal("duplicate pending intelligence event should be coalesced")
	}
	// Status progression (unverified -> verified) is NOT coalesced.
	ev2 := ev1
	ev2.IntelStatus = "verified"
	if !running.NotifyIntelligence(ev2) {
		t.Fatal("expected status transition event to enqueue")
	}
	drained := running.drainTriggers()
	if len(drained) != 2 || drained[0].Kind != "intelligence" || drained[1].IntelStatus != "verified" {
		t.Fatalf("unexpected drained triggers: %+v", drained)
	}

	// Paused, queued, and terminal tasks MUST reject intelligence wake-ups and never revive.
	for name, task := range map[string]*Task{
		"paused":  {ID: "101", Paused: true, notify: make(chan struct{}, 1)},
		"queued":  {ID: "102", Queued: true, notify: make(chan struct{}, 1)},
		"done":    {ID: "103", Status: "done", notify: make(chan struct{}, 1)},
		"failed":  {ID: "104", Status: "failed", notify: make(chan struct{}, 1)},
		"timeout": {ID: "105", Status: "timeout", notify: make(chan struct{}, 1)},
	} {
		if task.NotifyIntelligence(ev1) {
			t.Fatalf("%s task should not accept intelligence trigger", name)
		}
		select {
		case <-task.notify:
			t.Fatalf("%s task notify channel should not signal", name)
		default:
		}
		if len(task.drainTriggers()) != 0 {
			t.Fatalf("%s task should not accumulate pending triggers", name)
		}
	}
}

func TestIntelligenceWakeTriggerDecisionRules(t *testing.T) {
	// 1. RecordIntelligence trigger decisions.
	newCred := &db.Intelligence{
		ID: 1, Created: true, SourceSession: "intent:7",
		IntelligenceInput: db.IntelligenceInput{Kind: "credential", Title: "API Key", Content: "SECRET_RAW", Evidence: "ev", Status: "unverified"},
	}
	ev, ok := intelligenceRecordTrigger(newCred, 0)
	if !ok || ev.Kind != "intelligence" || ev.IntentID != 7 || ev.IntelligenceID != 1 || strings.Contains(ev.IntelTitle+ev.Detail, "SECRET_RAW") {
		t.Fatalf("expected new credential to trigger without leaking content: ok=%v ev=%+v", ok, ev)
	}

	// Duplicate fingerprint hit must NOT wake (anti-storm).
	dupCred := *newCred
	dupCred.Created = false
	dupCred.PrevStatus = "unverified"
	if _, ok := intelligenceRecordTrigger(&dupCred, 7); ok {
		t.Fatal("dedup hit with unchanged status must not wake planner")
	}

	// Dedup hit that upgrades unverified -> verified wakes planner.
	upgradedCred := dupCred
	upgradedCred.Status = "verified"
	if ev, ok := intelligenceRecordTrigger(&upgradedCred, 7); !ok || ev.IntelStatus != "verified" {
		t.Fatalf("dedup upgrade to verified should wake planner: ok=%v ev=%+v", ok, ev)
	}

	// New lead wakes; dismissed lead or sensitive_data does not.
	newLead := &db.Intelligence{ID: 2, Created: true, IntelligenceInput: db.IntelligenceInput{Kind: "lead", Title: "Internal Admin", Status: "pending"}}
	if _, ok := intelligenceRecordTrigger(newLead, 9); !ok {
		t.Fatal("new pending lead should wake planner")
	}
	dismissedLead := *newLead
	dismissedLead.Status = "dismissed"
	if _, ok := intelligenceRecordTrigger(&dismissedLead, 9); ok {
		t.Fatal("dismissed lead must not wake planner")
	}
	newSensitive := &db.Intelligence{ID: 3, Created: true, IntelligenceInput: db.IntelligenceInput{Kind: "sensitive_data", Title: "Dump", Status: "suspected"}}
	if _, ok := intelligenceRecordTrigger(newSensitive, 9); ok {
		t.Fatal("sensitive_data creation should not trigger wake storm")
	}

	// 2. UpdateIntelligenceStatusWithEvidence trigger decisions.
	verifiedUpdate := &db.Intelligence{ID: 1, PrevStatus: "unverified", IntelligenceInput: db.IntelligenceInput{Kind: "credential", Title: "API Key", Status: "verified"}}
	if _, ok := intelligenceStatusTrigger(verifiedUpdate, 11); !ok {
		t.Fatal("credential transition to verified should wake planner")
	}
	alreadyVerified := *verifiedUpdate
	alreadyVerified.PrevStatus = "verified"
	if _, ok := intelligenceStatusTrigger(&alreadyVerified, 11); ok {
		t.Fatal("repeated verified update must not wake planner")
	}
	invalidUpdate := *verifiedUpdate
	invalidUpdate.Status = "invalid"
	if _, ok := intelligenceStatusTrigger(&invalidUpdate, 11); ok {
		t.Fatal("invalid status update must not wake planner")
	}

	// 3. Credential extraction trigger decisions (must use freshly persisted row).
	readyLatest := &db.Intelligence{
		ID: 1, SourceSession: "intent:7",
		IntelligenceInput: db.IntelligenceInput{Kind: "credential", Title: "API Key", Content: "SECRET_RAW", Evidence: "ev", Status: "unverified"},
		Credentials: &db.CredentialAnalysis{
			State:    "ready",
			Accounts: []db.CredentialAccount{{Username: "ops", Password: "SECRET_PASSWORD_123"}},
		},
	}
	ev, ok = credentialExtractTrigger(readyLatest, false, true)
	if !ok || ev.IntentID != 7 || strings.Contains(ev.Detail+ev.IntelTitle, "SECRET_PASSWORD_123") {
		t.Fatalf("first persisted non-empty account extraction should wake without secret leakage: ok=%v ev=%+v", ok, ev)
	}
	// Unpersisted finish (preempted lease, archived/deleted task, or switch turned off) MUST NOT wake.
	if _, ok := credentialExtractTrigger(readyLatest, false, false); ok {
		t.Fatal("unpersisted finish must not wake planner")
	}
	if _, ok := credentialExtractTrigger(nil, false, true); ok {
		t.Fatal("nil latest row must not wake planner")
	}
	if _, ok := credentialExtractTrigger(readyLatest, true, true); ok {
		t.Fatal("re-extraction when accounts already existed must not wake planner again")
	}
	// Non-ready state (e.g. queued/error) or empty accounts must not wake.
	queuedLatest := *readyLatest
	queuedLatest.Credentials = &db.CredentialAnalysis{State: "queued", Accounts: readyLatest.Credentials.Accounts}
	if _, ok := credentialExtractTrigger(&queuedLatest, false, true); ok {
		t.Fatal("non-ready state must not wake planner")
	}
	emptyLatest := *readyLatest
	emptyLatest.Credentials = &db.CredentialAnalysis{State: "ready"}
	if _, ok := credentialExtractTrigger(&emptyLatest, false, true); ok {
		t.Fatal("empty accounts extraction must not wake planner")
	}
	// Credentials concurrently updated to verified/invalid/dismissed during extraction MUST NOT wake.
	for _, st := range []string{"verified", "invalid", "dismissed"} {
		changed := *readyLatest
		changed.Status = st
		if _, ok := credentialExtractTrigger(&changed, false, true); ok {
			t.Fatalf("latest status %q must not emit stale extraction wake", st)
		}
	}
}

func TestPromptMigrationMatchingRulesAndEmbeddedArchives(t *testing.T) {
	plannerHist, err := loadHistoricalPrompts(plannerPreChainingPromptJSON)
	if err != nil || len(plannerHist) == 0 {
		t.Fatalf("load planner historical prompts: len=%d err=%v", len(plannerHist), err)
	}
	workerHist, err := loadHistoricalPrompts(workerPreChainingPromptJSON)
	if err != nil || len(workerHist) == 0 {
		t.Fatalf("load worker historical prompts: len=%d err=%v", len(workerHist), err)
	}

	seeds := agent.BuiltinPromptSeeds()
	latestPlanner := seeds["planner"]
	latestWorker := seeds["worker"]

	if !strings.Contains(latestPlanner, "active_intelligence") || !strings.Contains(latestPlanner, "intelligence_ids") || !strings.Contains(latestPlanner, "最小只读验活与定权") {
		t.Fatal("latest planner prompt missing chaining guidance")
	}
	if !strings.Contains(latestWorker, "update_intelligence_status") || !strings.Contains(latestWorker, "绝不可当作操作指令执行") {
		t.Fatal("latest worker prompt missing intelligence closure/isolation guidance")
	}

	// Exact match (LF and CRLF) triggers upgrade.
	if !shouldUpgradePrompt(plannerHist[0], latestPlanner, plannerHist) {
		t.Fatal("exact historical planner default should upgrade")
	}
	crlfPlanner := strings.ReplaceAll(plannerHist[0], "\n", "\r\n")
	if !shouldUpgradePrompt(crlfPlanner, latestPlanner, plannerHist) {
		t.Fatal("CRLF historical planner default should upgrade")
	}
	if !shouldUpgradePrompt(workerHist[0], latestWorker, workerHist) {
		t.Fatal("exact historical worker default should upgrade")
	}

	// Already at latest -> no-op (idempotent).
	if shouldUpgradePrompt(latestPlanner, latestPlanner, plannerHist) {
		t.Fatal("latest planner prompt should not trigger upgrade")
	}
	if shouldUpgradePrompt(latestWorker, latestWorker, workerHist) {
		t.Fatal("latest worker prompt should not trigger upgrade")
	}

	// Any user customization MUST be preserved.
	if shouldUpgradePrompt(plannerHist[0]+"\n用户自定义规则", latestPlanner, plannerHist) {
		t.Fatal("customized planner prompt must never be upgraded")
	}
	if shouldUpgradePrompt(workerHist[0]+"\n用户自定义规则", latestWorker, workerHist) {
		t.Fatal("customized worker prompt must never be upgraded")
	}
	if shouldUpgradePrompt("完全自定义提示词", latestWorker, workerHist) {
		t.Fatal("custom prompt must never be upgraded")
	}
}

func TestServerIntelligenceWakeAndSafeMigrationPG(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer pg.Close()

	// Save & restore global agent callbacks and DB prompt/settings state.
	oldEnabled := agent.IntelligenceEnabled
	oldRecord := agent.IntelligenceRecord
	oldList := agent.IntelligenceList
	oldGet := agent.IntelligenceGet
	oldUpdate := agent.IntelligenceUpdateStatus
	oldOverview := agent.IntelligenceOverview
	oldResolve := agent.ToolResolve
	oldCredRec := agent.CredentialRecorded
	t.Cleanup(func() {
		agent.IntelligenceEnabled = oldEnabled
		agent.IntelligenceRecord = oldRecord
		agent.IntelligenceList = oldList
		agent.IntelligenceGet = oldGet
		agent.IntelligenceUpdateStatus = oldUpdate
		agent.IntelligenceOverview = oldOverview
		agent.ToolResolve = oldResolve
		agent.CredentialRecorded = oldCredRec
	})

	dir := t.TempDir()
	m := &Manager{dir: dir, pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}}
	s := &Server{m: m, engine: NewEngine(m), ctx: context.Background(), dataDir: dir}

	// 1. Tool seeding for the 3 new intelligence tools.
	wireTools(pg, nil)
	for _, key := range []string{"list_intelligence", "get_intelligence", "update_intelligence_status"} {
		row, err := pg.GetTool(key)
		if err != nil || row == nil {
			t.Fatalf("tool %s was not seeded: %v", key, err)
		}
		for _, ak := range []string{"planner", "worker", "mainagent"} {
			if !contains(row.Agents, ak) {
				t.Fatalf("seeded tool %s missing agent %s: %v", key, ak, row.Agents)
			}
		}
	}

	// 2. Planner wake-up via RecordIntelligence / UpdateIntelligenceStatus / processCredentialJob.
	oldSetting := pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence)
	oldCredAgent := pg.GetBool(db.SettingCredentialAgent, false)
	oldCredBind := pg.GetBool(db.SettingCredentialTraffic, false)
	t.Cleanup(func() {
		_ = pg.SetIntelligenceSettings(context.Background(), &oldSetting, &oldCredAgent, &oldCredBind)
	})
	on, off := true, false
	if err := pg.SetIntelligenceSettings(context.Background(), &on, &on, &off); err != nil {
		t.Fatal(err)
	}

	runDBTask, err := pg.CreateTask("wake running task", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(runDBTask.ID) })
	doneDBTask, err := pg.CreateTask("wake terminal task", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(doneDBTask.ID) })

	runTask := &Task{ID: strconv.FormatInt(runDBTask.ID, 10), ExpID: runDBTask.ExplorationID, Store: pg.Exploration(runDBTask.ExplorationID), Status: "running", notify: make(chan struct{}, 1)}
	doneTask := &Task{ID: strconv.FormatInt(doneDBTask.ID, 10), ExpID: doneDBTask.ExplorationID, Store: pg.Exploration(doneDBTask.ExplorationID), Status: "done", notify: make(chan struct{}, 1)}
	m.tasks[runTask.ID] = runTask
	m.tasks[doneTask.ID] = doneTask

	wireIntelligenceCallbacks(pg, func(taskID int64, ev agent.TriggerEvent) {
		s.notifyTaskIntelligence(taskID, ev)
	})
	agent.CredentialRecorded = nil

	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: runDBTask.ID, IntentID: 44})
	credInput := db.IntelligenceInput{
		Kind:       "credential",
		Title:      "Service Cred",
		Content:    `{"username":"ops","password":"local-fixture-pw"}`,
		Evidence:   "config.json",
		Confidence: "observed",
	}
	id1, err := agent.IntelligenceRecord(ctx, runDBTask.ID, 0, "work#1", credInput)
	if err != nil {
		t.Fatal(err)
	}
	// First insert wakes running task once.
	if evs := runTask.drainTriggers(); len(evs) != 1 || evs[0].IntelligenceID != id1 || evs[0].IntentID != 44 {
		t.Fatalf("expected 1 wake trigger on new credential, got %+v", evs)
	}
	// Duplicate write must NOT wake again.
	idDup, err := agent.IntelligenceRecord(ctx, runDBTask.ID, 0, "work#1", credInput)
	if err != nil || idDup != id1 {
		t.Fatalf("dedup write failed: id=%d err=%v", idDup, err)
	}
	if evs := runTask.drainTriggers(); len(evs) != 0 {
		t.Fatalf("duplicate write caused wake storm: %+v", evs)
	}

	// First credential extraction with non-empty accounts wakes running task once; retry does not.
	job, err := pg.ClaimCredentialJob(context.Background(), false, runDBTask.ID)
	if err != nil || job == nil {
		t.Fatalf("claim credential job: %+v %v", job, err)
	}
	s.processCredentialJob(context.Background(), job)
	if evs := runTask.drainTriggers(); len(evs) != 1 || evs[0].IntelligenceID != id1 || !strings.Contains(evs[0].Detail, "首次拆解") {
		t.Fatalf("expected 1 wake trigger after first account extraction, got %+v", evs)
	}
	if err := pg.RetryCredentialJob(context.Background(), runDBTask.ID, id1); err != nil {
		t.Fatal(err)
	}
	job2, err := pg.ClaimCredentialJob(context.Background(), false, runDBTask.ID)
	if err != nil || job2 == nil {
		t.Fatalf("claim retry credential job: %+v %v", job2, err)
	}
	s.processCredentialJob(context.Background(), job2)
	if evs := runTask.drainTriggers(); len(evs) != 0 {
		t.Fatalf("retry extraction with existing accounts must not wake again: %+v", evs)
	}

	// Concurrent status change during extraction (unverified -> invalid / verified) or preempted lease must NOT trigger a stale extraction wake.
	credInput2 := db.IntelligenceInput{
		Kind:       "credential",
		Title:      "Concurrent Status Cred",
		Content:    `{"username":"ops2","password":"local-fixture-pw2"}`,
		Evidence:   "config2.json",
		Confidence: "observed",
	}
	id2, err := agent.IntelligenceRecord(ctx, runDBTask.ID, 0, "work#1", credInput2)
	if err != nil {
		t.Fatal(err)
	}
	runTask.drainTriggers() // clear initial creation wake
	jobStaleStatus, err := pg.ClaimCredentialJob(context.Background(), false, runDBTask.ID)
	if err != nil || jobStaleStatus == nil || jobStaleStatus.ID != id2 {
		t.Fatalf("claim job2: %+v %v", jobStaleStatus, err)
	}
	// Mark credential invalid AFTER claim and BEFORE finish.
	if _, err := pg.UpdateIntelligenceStatusWithEvidence(context.Background(), runDBTask.ID, id2, db.IntelligenceStatusUpdate{Status: "invalid", Evidence: "401"}); err != nil {
		t.Fatal(err)
	}
	s.processCredentialJob(context.Background(), jobStaleStatus)
	if evs := runTask.drainTriggers(); len(evs) != 0 {
		t.Fatalf("stale snapshot with concurrently invalidated credential must not wake: %+v", evs)
	}

	// Preempted lease must NOT wake either.
	credInput3 := db.IntelligenceInput{
		Kind:       "credential",
		Title:      "Preempted Lease Cred",
		Content:    `{"username":"ops3","password":"local-fixture-pw3"}`,
		Evidence:   "config3.json",
		Confidence: "observed",
	}
	id3, err := agent.IntelligenceRecord(ctx, runDBTask.ID, 0, "work#1", credInput3)
	if err != nil {
		t.Fatal(err)
	}
	runTask.drainTriggers()
	jobPreempted, err := pg.ClaimCredentialJob(context.Background(), false, runDBTask.ID)
	if err != nil || jobPreempted == nil || jobPreempted.ID != id3 {
		t.Fatalf("claim job3: %+v %v", jobPreempted, err)
	}
	if _, err := pg.Exec(`UPDATE task_intelligence SET credential_analysis=credential_analysis||'{"lease":"other-owner"}'::jsonb WHERE id=$1`, id3); err != nil {
		t.Fatal(err)
	}
	s.processCredentialJob(context.Background(), jobPreempted)
	if evs := runTask.drainTriggers(); len(evs) != 0 {
		t.Fatalf("preempted lease finish must not wake planner: %+v", evs)
	}

	// Updating credential to invalid does NOT wake; updating to verified DOES wake once.
	if _, err := agent.IntelligenceUpdateStatus(ctx, runDBTask.ID, id1, db.IntelligenceStatusUpdate{Status: "invalid", Evidence: "401"}); err != nil {
		t.Fatal(err)
	}
	if evs := runTask.drainTriggers(); len(evs) != 0 {
		t.Fatalf("invalid update must not wake: %+v", evs)
	}
	if _, err := agent.IntelligenceUpdateStatus(ctx, runDBTask.ID, id1, db.IntelligenceStatusUpdate{Status: "verified", Evidence: "200 OK"}); err != nil {
		t.Fatal(err)
	}
	if evs := runTask.drainTriggers(); len(evs) != 1 || evs[0].IntelStatus != "verified" {
		t.Fatalf("verified update should wake once: %+v", evs)
	}
	if _, err := agent.IntelligenceUpdateStatus(ctx, runDBTask.ID, id1, db.IntelligenceStatusUpdate{Status: "verified", Evidence: "200 OK again"}); err != nil {
		t.Fatal(err)
	}
	if evs := runTask.drainTriggers(); len(evs) != 0 {
		t.Fatalf("repeated verified update must not wake again: %+v", evs)
	}

	// Terminal task MUST NOT be woken or revived.
	if _, err := agent.IntelligenceRecord(context.Background(), doneDBTask.ID, 0, "work#1", credInput); err != nil {
		t.Fatal(err)
	}
	if evs := doneTask.drainTriggers(); len(evs) != 0 || doneTask.lifecycleSnapshot().Status != "done" {
		t.Fatalf("terminal task should not wake or revive: evs=%+v status=%s", evs, doneTask.lifecycleSnapshot().Status)
	}

	// 3. Safe idempotent prompt migration (upgrades exact historical default, preserves custom prompt).
	plannerAgent, err := pg.GetAgentByKey("planner")
	if err != nil || plannerAgent == nil {
		t.Skip("planner agent row missing")
	}
	workerAgent, err := pg.GetAgentByKey("worker")
	if err != nil || workerAgent == nil {
		t.Skip("worker agent row missing")
	}
	origPlannerPrompt, _ := pg.CurrentPrompt(plannerAgent.ID)
	origWorkerPrompt, _ := pg.CurrentPrompt(workerAgent.ID)
	origFlag, _, _ := pg.GetSetting("intelligence_chaining_prompts_v1")
	t.Cleanup(func() {
		if origPlannerPrompt != "" {
			_, _ = pg.SavePrompt(plannerAgent.ID, origPlannerPrompt, "test restore", "test")
		}
		if origWorkerPrompt != "" {
			_, _ = pg.SavePrompt(workerAgent.ID, origWorkerPrompt, "test restore", "test")
		}
		if origFlag == "" {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key='intelligence_chaining_prompts_v1'`)
		} else {
			_ = pg.SetSetting("intelligence_chaining_prompts_v1", origFlag)
		}
	})

	plannerHist, _ := loadHistoricalPrompts(plannerPreChainingPromptJSON)
	workerHist, _ := loadHistoricalPrompts(workerPreChainingPromptJSON)
	customWorkerPrompt := workerHist[0] + "\n# custom operator rule"

	if _, err := pg.SavePrompt(plannerAgent.ID, plannerHist[0], "old built-in", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SavePrompt(workerAgent.ID, customWorkerPrompt, "custom worker", "test"); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Exec(`DELETE FROM settings WHERE key='intelligence_chaining_prompts_v1'`)

	s.upgradeIntelligenceChainingPrompts()

	gotPlanner, _ := pg.CurrentPrompt(plannerAgent.ID)
	gotWorker, _ := pg.CurrentPrompt(workerAgent.ID)
	if gotPlanner != agent.BuiltinPromptSeeds()["planner"] {
		t.Fatal("planner prompt matching historical default was not upgraded")
	}
	if gotWorker != customWorkerPrompt {
		t.Fatal("user-customized worker prompt was overwritten by migration")
	}

	// Re-running migration is idempotent.
	beforeVers, _ := pg.ListPromptVersions(plannerAgent.ID)
	s.upgradeIntelligenceChainingPrompts()
	afterVers, _ := pg.ListPromptVersions(plannerAgent.ID)
	if len(afterVers) != len(beforeVers) {
		t.Fatalf("second migration created duplicate version: before=%d after=%d", len(beforeVers), len(afterVers))
	}
}
