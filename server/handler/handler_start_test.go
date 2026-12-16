package handler

import (
	"context"
	"strings"
	"testing"
)

func TestStartRejectsMissingDependencies(t *testing.T) {
	_, err := Start(context.Background(), Services{})
	if err == nil {
		t.Fatal("缺少依赖时 Start 必须返回错误")
	}
	if !strings.Contains(err.Error(), "DB") {
		t.Fatalf("错误应指出缺少 DB，实际: %v", err)
	}
}
