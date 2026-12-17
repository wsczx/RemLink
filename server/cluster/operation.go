package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/wsczx/remlink/base"
)

func TLSConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: base.GetCfg().ClusterTLSInsecure}
}

const operationExecutePath = "/cluster/rpc/execute"

type OperationRequest struct {
	RequestID string          `json:"request_id"`
	NodeID    string          `json:"node_id"`
	Action    string          `json:"action"`
	Payload   json.RawMessage `json:"payload"`
}

type OperationResponse struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
}

type OperationClient struct {
	token  string
	client *http.Client
}

func NewOperationClient(token string) *OperationClient {
	return &OperationClient{
		token: token,
		client: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: TLSConfig(),
			},
		},
	}
}

func (c *OperationClient) Execute(ctx context.Context, adminAddr string, req OperationRequest) error {
	adminAddr = strings.TrimSpace(adminAddr)
	if adminAddr == "" {
		return errors.New("节点未配置管理地址")
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(adminAddr, "/")+operationExecutePath, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-Cluster-Token", c.token)
	httpReq.Header.Set("X-Cluster-Node", req.NodeID)

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var body struct {
			Msg string `json:"msg"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		if body.Msg != "" {
			return errors.New("节点操作失败: " + body.Msg)
		}
		return errors.New("节点操作失败: " + resp.Status)
	}
	return nil
}
