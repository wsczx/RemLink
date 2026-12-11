package dbdata

import "time"

type TrafficSettlement struct {
	Id           int       `json:"id" xorm:"pk autoincr not null"`
	SessionToken string    `json:"session_token" xorm:"varchar(64) not null unique(TrafficSettlementKey)"`
	Period       string    `json:"period" xorm:"varchar(32) not null unique(TrafficSettlementKey)"`
	Cursor       int64     `json:"cursor" xorm:"BigInt not null unique(TrafficSettlementKey)"`
	Delta        int64     `json:"delta" xorm:"BigInt not null"`
	Username     string    `json:"username" xorm:"varchar(60)"`
	CreatedAt    time.Time `json:"created_at" xorm:"DateTime created"`
}
