package auth

import (
	"fmt"
	"time"
)

type StepResult int

const (
	StepPass    StepResult = iota // 认证通过，继续下一步
	StepPending                   // 需要客户端额外输入（如 OTP 码、SSO 重定向）
	StepFail                      // 认证失败，终止管道
)

func (s StepResult) String() string {
	switch s {
	case StepPass:
		return "Pass"
	case StepPending:
		return "Pending"
	case StepFail:
		return "Fail"
	default:
		return "Unknown"
	}
}

// 是认证步骤的接口
type Authenticator interface {
	Name() string
	Authenticate(ctx *Context) (StepResult, error)
}

// 是支持交互式挑战的认证器接口
type Challenger interface {
	Authenticator
	Challenge() *ChallengeInfo
}

// 是不发起挑战的默认实现
type NopChallenger struct{}

func (NopChallenger) Challenge() *ChallengeInfo { return nil }

// 管道暂停状态
type PipelineState struct {
	StepIdx     int
	PassedSteps []string
}

// 管道执行结果
type PipelineResult struct {
	Result      StepResult
	Err         error
	CheckFailed bool // 断点期间用户复核失败，不计锁定、不写失败审计
	Username    string
	GroupName   string
	Info        string

	LimitTime *time.Time // 用户过期时间，由认证器加载到 ctx.UserInfo 后填入

	Challenge   *ChallengeInfo
	State       PipelineState
	PrevStepIdx int    // 执行前的管道步号，首次认证为 -1。用于判断挑战是否原地踏步
	Token       string // 挑战 token，StepPending 时有效，供后续断点恢复
}

// 判断管道是否在挑战步骤原地踏步（即挑战码错误，未推进到下一步）
// < 0 表示首次认证
func (r *PipelineResult) IsChallengeRetry() bool {
	if r.PrevStepIdx < 0 {
		return false
	}
	return r.Result == StepPending && r.State.StepIdx == r.PrevStepIdx
}

type Pipeline struct {
	Steps         []Authenticator
	challengeStep int // 返回 StepPending 的步骤索引
}

// 根据配置创建认证管道
func GetPipeline(profile GroupAuthProfile, sources *Sources) (*Pipeline, error) {
	if len(profile.Step) == 0 {
		return nil, fmt.Errorf("认证配置未包含任何步骤")
	}

	steps := make([]Authenticator, 0, len(profile.Step))
	for i, cfg := range profile.Step {
		factory, ok := Registry.GetFactory(cfg.Type)
		if !ok {
			return nil, fmt.Errorf("未知认证类型 %q（步骤 %d，可用: %v）", cfg.Type, i, Registry.RegisteredNames())
		}

		authInst := factory()

		// 注入 Provider 配置
		if cfg.Provider != "" {
			if sources == nil || sources.Providers == nil {
				return nil, fmt.Errorf("步骤 %d 引用了 Provider %q，但未提供数据来源", i, cfg.Provider)
			}
			configMap, err := sources.Providers.Config(cfg.Provider, cfg.Type)
			if err != nil {
				return nil, fmt.Errorf("解析 Provider %q（步骤 %d）失败: %w", cfg.Provider, i, err)
			}
			if len(configMap) > 0 {
				if err := GetProviderConfigFromMap(configMap, authInst); err != nil {
					return nil, fmt.Errorf("解析 %q 配置（步骤 %d）失败: %w", cfg.Type, i, err)
				}
			}
		}

		steps = append(steps, authInst)
	}

	return &Pipeline{Steps: steps}, nil
}

func (p *Pipeline) Run(ctx *Context) (StepResult, error) {
	return p.runFrom(ctx, 0)
}

func (p *Pipeline) Resume(ctx *Context, fromStep int) (StepResult, error) {
	if fromStep < 0 || fromStep >= len(p.Steps) {
		return StepFail, fmt.Errorf("无效的恢复步骤: %d", fromStep)
	}
	return p.runFrom(ctx, fromStep)
}

func (p *Pipeline) ChallengeStep() int {
	return p.challengeStep
}

func (p *Pipeline) GetChallenger() Challenger {
	if p.challengeStep >= 0 && p.challengeStep < len(p.Steps) {
		if c, ok := p.Steps[p.challengeStep].(Challenger); ok {
			return c
		}
	}
	return nil
}

func (p *Pipeline) runFrom(ctx *Context, start int) (StepResult, error) {
	p.challengeStep = -1

	for i := start; i < len(p.Steps); i++ {
		step := p.Steps[i]

		result, err := step.Authenticate(ctx)
		if err != nil {
			return StepFail, fmt.Errorf("%s: %w", step.Name(), err)
		}

		switch result {
		case StepFail:
			return StepFail, nil
		case StepPending:
			p.challengeStep = i
			return StepPending, nil
		case StepPass:
			if step.Name() != "forcepwd" {
				ctx.AddPassedStep(step.Name())
			}
			continue
		default:
			return StepFail, fmt.Errorf("%s: 未知认证结果 %d", step.Name(), result)
		}
	}

	// 所有步骤通过后，校验证书身份与最终身份一致性
	if ctx.Identity != "" && ctx.Conn.Username != ctx.Identity {
		return StepFail, fmt.Errorf("证书身份(%s)与认证身份(%s)不一致", ctx.Identity, ctx.Conn.Username)
	}

	return StepPass, nil
}
