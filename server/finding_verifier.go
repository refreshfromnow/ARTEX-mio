package server

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) findingVerifyEnabled() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return defaultFindingVerifyEnabled
	}
	return s.m.pg.GetBool(settingFindingVerifyEnabled, defaultFindingVerifyEnabled)
}

func (s *Server) findingVerifyMode() string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return defaultFindingVerifyMode
	}
	raw, ok, err := s.m.pg.GetSetting(settingFindingVerifyMode)
	if err != nil || !ok {
		return defaultFindingVerifyMode
	}
	if mode, valid := agent.NormalizeFindingVerifyMode(raw); valid {
		return mode
	}
	return defaultFindingVerifyMode
}

// findingRecorderForTask returns the pre-ingestion verifying FindingRecorder
// wired for a task's Worker, Planner, MainAgent, and pinned Workers.
func (s *Server) findingRecorderForTask(t *Task) agent.FindingRecorder {
	return &verifyingFindingRecorder{
		s: s,
		t: t,
	}
}

type verifyingFindingRecorder struct {
	s      *Server
	t      *Task
	base   agent.FindingRecorder
	verify func(context.Context, agent.VerifyFindingRequest) (*agent.VerifyFindingResult, error)
}

func (r *verifyingFindingRecorder) persist(ctx context.Context, input db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	if r.base != nil {
		return r.base.Record(ctx, input, refs)
	}
	return r.s.evidenceStore().Record(ctx, input, refs)
}

func (r *verifyingFindingRecorder) resolveProvider(t *Task) (prov llm.Provider, model string, window int, nonStreaming bool, maxTokens int, err error) {
	if r.s == nil {
		return nil, "", 0, false, 0, errors.New("server unavailable for finding verification")
	}
	// Precedence: verifier agent binding -> task LLM profile chain -> global model.
	if t != nil && r.s.m != nil && r.s.m.pg != nil {
		rt := &taskLLMRuntime{s: r.s, taskID: t.ID, agentKey: agent.VerifierAgentKey}
		if _, checkErr := rt.current(); checkErr != nil {
			return nil, "", 0, false, 0, checkErr
		}
		return rt, "task-router", rt.CompactionWindow(), rt.nonStreaming(), rt.maxTokens(), nil
	}
	if p, cfg, ok := r.s.agentBindingProvider(agent.VerifierAgentKey); ok {
		return p, cfg.Model, cfg.ContextWindowK * 1000, !cfg.Stream, cfg.MaxTokens, nil
	}
	if p, cfg, ok := r.s.globalProvider(); ok {
		return p, cfg.Model, cfg.ContextWindowK * 1000, !cfg.Stream, cfg.MaxTokens, nil
	}
	return nil, "", 0, false, 0, errors.New("未找到可用于发现入库核验的 LLM 模型配置")
}

func (r *verifyingFindingRecorder) Record(ctx context.Context, input db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	if r == nil || r.s == nil {
		return nil, errors.New("核验记录器未初始化")
	}
	// 1) Check global toggle first; when off, bypass model verification while
	//    Layer-1 deterministic checks already executed in ToolSet.addFinding.
	if !r.s.findingVerifyEnabled() {
		return r.persist(ctx, input, refs)
	}

	// 2) Check verifier role enabled status and optional turn/duration overrides.
	//    DB read errors fail closed (never silently persist unverified findings).
	var maxTurns int
	var maxDuration time.Duration
	if r.s.m != nil && r.s.m.pg != nil {
		va, err := r.s.m.pg.GetAgentByKey(agent.VerifierAgentKey)
		if err != nil {
			return nil, fmt.Errorf("读取发现入库核验角色配置失败: %w", err)
		}
		if va != nil {
			if !va.Enabled {
				return r.persist(ctx, input, refs)
			}
			if va.MaxTurns > 0 {
				maxTurns = va.MaxTurns
			}
			if va.RunSecs > 0 {
				maxDuration = time.Duration(va.RunSecs) * time.Second
			}
		}
	}

	task := r.t
	taskID := input.TaskID
	if taskID <= 0 && task != nil {
		taskID, _ = strconv.ParseInt(task.ID, 10, 64)
	}
	if taskID <= 0 {
		taskID = agent.RunInfoFrom(ctx).TaskID
	}
	if task == nil && taskID > 0 && r.s.m != nil {
		task, _ = r.s.m.Task(strconv.FormatInt(taskID, 10))
	}

	mode := r.s.findingVerifyMode()
	prov, model, window, nonStreaming, maxTokens, err := r.resolveProvider(task)
	if err != nil {
		return nil, fmt.Errorf("初始化发现入库核验模型失败: %w", err)
	}

	var store *db.ExplorationStore
	var expID int64
	var hooks harness.HookRunner
	var emitFn func(db.Activity)
	var activities []db.IntentExternalActivity
	var readActivityDetail func(context.Context, int64, int) (*db.ActivityDetailChunk, error)

	if task != nil {
		store = task.Store
		expID = task.ExpID
		if task.Guard != nil {
			hooks = task.Guard.Hooks()
		}
		if r.s.engine != nil {
			emitFn = func(a db.Activity) {
				r.s.engine.emitActivity(task, a)
			}
		}
		if store != nil && input.IntentID > 0 {
			acts, actErr := store.ListIntentExternalActivities(ctx, input.IntentID, db.DefaultFindingReviewActivitiesLimit)
			if actErr != nil {
				return nil, fmt.Errorf("加载意图历史活动记录失败: %w", actErr)
			}
			activities = acts
			intentID := input.IntentID
			readActivityDetail = func(callCtx context.Context, activityID int64, offset int) (*db.ActivityDetailChunk, error) {
				return store.ReadIntentActivityDetail(callCtx, intentID, activityID, offset, db.MaxActivityDetailReadBytes)
			}
		}
	}

	verifyCtx := llmrec.WithWorker(ctx, agent.VerifierAgentKey)
	if task != nil {
		verifyCtx = llmrec.WithTaskID(verifyCtx, task.ID)
		verifyCtx = intercept.WithTaskContext(verifyCtx, task.ID, agent.VerifierAgentKey, emitFn)
	} else if taskID > 0 {
		verifyCtx = llmrec.WithTaskID(verifyCtx, strconv.FormatInt(taskID, 10))
	}

	workDir := ""
	proxyAddr := ""
	proxyCA := ""
	if r.s.m != nil {
		workDir = r.s.m.dir
		proxyAddr = r.s.m.ProxyAddr()
		proxyCA = r.s.m.ProxyCACert()
	}

	req := agent.VerifyFindingRequest{
		Mode:               mode,
		Provider:           prov,
		Model:              model,
		WorkDir:            workDir,
		TaskID:             taskID,
		ExplorationID:      expID,
		IntentID:           input.IntentID,
		Store:              store,
		Finding:            input,
		Refs:               refs,
		Activities:         activities,
		ReadActivityDetail: readActivityDetail,
		BuildTrafficTools: func(tc agent.VerifierTrafficContext) []actool.CoreTool {
			return r.s.buildVerifierTrafficTools(taskID, input.IntentID, tc)
		},
		Hooks:        hooks,
		Emit:         emitFn,
		ProxyAddr:    proxyAddr,
		ProxyCACert:  proxyCA,
		MaxTurns:     maxTurns,
		MaxDuration:  maxDuration,
		Window:       window,
		NonStreaming: nonStreaming,
		MaxTokens:    maxTokens,
	}

	verifyFn := r.verify
	if verifyFn == nil {
		verifyFn = agent.VerifyFinding
	}
	res, err := verifyFn(verifyCtx, req)
	if err != nil {
		// Fail closed without returning *FindingReviewRejection so caller can retry
		// after transient operational errors and rejection budget is untouched.
		return nil, err
	}
	if res == nil {
		return nil, errors.New("独立核验未返回裁决结果，拒绝入库")
	}

	switch res.Verdict {
	case agent.VerdictApprove:
		verifiedInput := input
		verifiedInput.Evidence = agent.AppendVerificationEvidence(input.Evidence, res.AppendedEvidence)
		return r.persist(ctx, verifiedInput, refs)
	case agent.VerdictReject:
		return nil, &agent.FindingReviewRejection{
			Verdict: agent.VerdictReject,
			Reason:  strings.TrimSpace(res.Reason),
		}
	case agent.VerdictInconclusive:
		return nil, &agent.FindingReviewRejection{
			Verdict: agent.VerdictInconclusive,
			Reason:  strings.TrimSpace(res.Reason),
		}
	default:
		return nil, fmt.Errorf("独立核验返回未知裁决 %q，拒绝入库", res.Verdict)
	}
}
