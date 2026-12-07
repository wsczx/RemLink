package dbdata

import "github.com/wsczx/remlink/tunnel"

// xorm 审计记录适配
type AccessAuditSink struct {
	db *DB
}

func NewAccessAuditSink(db *DB) *AccessAuditSink { return &AccessAuditSink{db: db} }

func (s *AccessAuditSink) InsertBatch(rows []tunnel.AccessAuditRecord) error {
	if s == nil || s.db == nil || len(rows) == 0 {
		return nil
	}
	out := make([]AccessAudit, len(rows))
	for i, row := range rows {
		out[i] = AccessAudit{
			Id: row.Id, Username: row.Username, Nickname: row.Nickname,
			GroupName: row.GroupName, Protocol: row.Protocol,
			Src: row.Src, SrcPort: row.SrcPort, Dst: row.Dst, DstPort: row.DstPort,
			AccessProto: row.AccessProto, Info: row.Info, CreatedAt: row.CreatedAt,
		}
	}
	return s.db.InsertBatch(out)
}
