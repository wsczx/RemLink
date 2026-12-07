package tunnel

import "time"

// 数据面访问审计记录
type AccessAuditRecord struct {
	Id          int
	Username    string
	Nickname    string
	GroupName   string
	Protocol    uint8
	Src         string
	SrcPort     uint16
	Dst         string
	DstPort     uint16
	AccessProto uint8
	Info        string
	CreatedAt   time.Time
}

// 审计批量写入接口
type AuditWriter interface {
	InsertBatch([]AccessAuditRecord) error
}
