package dbdata

import (
	"fmt"

	"github.com/wsczx/remlink/auth"
)

type AuthOIDC struct {
	db *DB
	auth.OIDCConfig
}

func (st *Groups) GetAuthOidc(groupName string) (*AuthOIDC, error) {
	groupData := &Group{}
	if err := st.engine().Get("Name", groupName, groupData); err != nil {
		return nil, fmt.Errorf("用户组错误: %w", err)
	}
	return st.ResolveOidcConfig(groupData)
}

func (st *Groups) ResolveOidcConfig(g *Group) (*AuthOIDC, error) {
	cfg, err := resolveProviderConfig(st.db, g, "oidc", "OIDC")
	if err != nil {
		return nil, err
	}
	result := &AuthOIDC{db: st.db}
	if err := auth.GetProviderConfigFromMap(cfg, &result.OIDCConfig); err != nil {
		return nil, err
	}
	if result.IssuerURL == "" || result.ClientID == "" {
		return nil, fmt.Errorf("OIDC 配置不完整")
	}
	return result, nil
}
