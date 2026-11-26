package auth

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// 11 个内置认证器全部注册进注册表，且都能构建出管道步骤
func TestAllProvidersRegistered(t *testing.T) {
	ast := assert.New(t)

	r := NewProviderRegistry()
	RegisterProviders(r)

	for _, p := range providers {
		ast.True(r.IsRegistered(p.Name), "认证器 %q 未注册", p.Name)
	}

	ast.Len(providers, 11, "内置认证器应为 11 个")
}

// 每个内置认证器都能被 GetPipeline 装配成管道步骤
func TestAllProvidersBuildPipeline(t *testing.T) {
	ast := assert.New(t)

	RegisterProviders(Registry)

	for _, p := range providers {
		profile := GroupAuthProfile{Step: []AuthMethodConfig{{Type: p.Name}}}
		pipeline, err := GetPipeline(profile, &Sources{Providers: &fakeProviders{cfg: map[string]map[string]any{}}})
		ast.NoError(err, "认证器 %q 装配失败", p.Name)
		if pipeline != nil {
			ast.Len(pipeline.Steps, 1)
			ast.Equal(p.Name, pipeline.Steps[0].Name())
		}
	}
}
