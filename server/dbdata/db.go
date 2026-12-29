package dbdata

import (
	"reflect"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
	"xorm.io/xorm"
)

type Engine struct {
	engine *xorm.Engine
}

func NewEngine(engine *xorm.Engine) *Engine { return &Engine{engine: engine} }

// 返回底层 xorm 引擎，供封装未覆盖的复杂查询/事务/原生 SQL 使用
func (s *Engine) Engine() *xorm.Engine { return s.engine }

func (s *Engine) SetShowSQL(on bool) { s.engine.ShowSQL(on) }

func (s *Engine) Insert(v any) error {
	_, err := s.engine.InsertOne(v)
	return err
}

func (s *Engine) InsertBatch(v any) error {
	_, err := s.engine.Insert(v)
	return err
}

func (s *Engine) Update(field string, value any, v any) error {
	_, err := s.engine.Where(field+"=?", value).Update(v)
	return err
}

func (s *Engine) Delete(v any) error {
	_, err := s.engine.Delete(v)
	return err
}

func (s *Engine) Save(v any) error {
	_, err := s.engine.ID(extract(v, "Id")).AllCols().Update(v)
	return err
}

func (s *Engine) Get(field string, value any, dest any) error {
	return getOne(s.engine, field+"=?", dest, value)
}

func (s *Engine) GetWhere(where string, dest any, args ...any) error {
	return getOne(s.engine, where, dest, args...)
}

func (s *Engine) GetByID(id int, dest any) (bool, error) {
	return s.engine.ID(id).Get(dest)
}

func (s *Engine) Find(dest any, limit, page int) error {
	if limit <= 0 {
		return s.engine.OrderBy("id ASC").Find(dest)
	}
	return s.engine.OrderBy("id ASC").Limit(limit, (page-1)*limit).Find(dest)
}

func (s *Engine) FindWhere(dest any, limit, page int, where string, args ...any) error {
	if limit == 0 {
		return s.engine.Where(where, args...).OrderBy("id ASC").Find(dest)
	}
	return s.engine.Where(where, args...).OrderBy("id ASC").Limit(limit, (page-1)*limit).Find(dest)
}

func (s *Engine) Count(v any) int {
	n, _ := s.engine.Count(v)
	return int(n)
}

func (s *Engine) CountWhere(v any, where string, args ...any) int {
	n, _ := s.engine.Where(where, args...).Count(v)
	return int(n)
}

// 按条件更新指定列
func (s *Engine) UpdateColumns(where string, cols []string, v any, args ...any) (int64, error) {
	session := s.engine.Where(where, args...)
	if len(cols) > 0 {
		session.Cols(cols...)
	}
	return session.Update(v)
}

// 按主键更新指定列
func (s *Engine) UpdateColumnsByID(id any, cols []string, v any) (int64, error) {
	session := s.engine.ID(id)
	if len(cols) > 0 {
		session.Cols(cols...)
	}
	return session.Update(v)
}

// 按条件删除
func (s *Engine) DeleteWhere(v any, where string, args ...any) (int64, error) {
	return s.engine.Where(where, args...).Delete(v)
}

// 按条件查询单条记录
func getOne(engine *xorm.Engine, where string, dest any, args ...any) error {
	has, err := engine.Where(where, args...).Get(dest)
	if err != nil {
		return err
	}
	if !has {
		return utils.ErrNotFound
	}
	return nil
}

type table[T any] struct{ db *DB }

func (t *table[T]) engine() *Engine {
	if t == nil || t.db == nil || t.db.engine == nil {
		base.Fail("dbdata DB unbound")
	}
	return t.db.engine
}

func (t *table[T]) sql() *xorm.Engine {
	return t.engine().engine
}

// 按字段值加载单条记录
func (t *table[T]) Get(field string, value any) (*T, error) {
	var v T
	if err := t.engine().Get(field, value, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// 按条件加载单条记录
func (t *table[T]) GetWhere(where string, args ...any) (*T, error) {
	var v T
	if err := t.engine().GetWhere(where, &v, args...); err != nil {
		return nil, err
	}
	return &v, nil
}

// 查询列表；limit<=0 表示不分页
func (t *table[T]) Find(limit, page int) ([]T, error) {
	var vs []T
	if err := t.engine().Find(&vs, limit, page); err != nil {
		return nil, err
	}
	return vs, nil
}

// 按条件分页查询列表
func (t *table[T]) FindWhere(limit, page int, where string, args ...any) ([]T, error) {
	var vs []T
	if err := t.engine().FindWhere(&vs, limit, page, where, args...); err != nil {
		return nil, err
	}
	return vs, nil
}

// 返回模型对应的记录总数
func (t *table[T]) Count() int { return t.engine().Count(new(T)) }

// 返回符合条件的记录数
func (t *table[T]) CountWhere(where string, args ...any) int {
	return t.engine().CountWhere(new(T), where, args...)
}

// 插入单条记录
func (t *table[T]) Insert(v *T) error { return t.engine().Insert(v) }

// 批量插入记录
func (t *table[T]) InsertBatch(v any) error { return t.engine().InsertBatch(v) }

// 更新记录的全部字段
func (t *table[T]) Save(v *T) error { return t.engine().Save(v) }

// 按条件更新指定列
func (t *table[T]) UpdateColumns(where string, cols []string, v *T, args ...any) (int64, error) {
	return t.engine().UpdateColumns(where, cols, v, args...)
}

// 按主键更新指定列
func (t *table[T]) UpdateColumnsByID(id any, cols []string, v *T) error {
	_, err := t.engine().UpdateColumnsByID(id, cols, v)
	return err
}

// 按条件删除
func (t *table[T]) DeleteWhere(where string, args ...any) (int64, error) {
	return t.engine().DeleteWhere(new(T), where, args...)
}

// 按字段批量查询，可限定返回列
func (t *table[T]) FindIn(field string, values any, cols ...string) ([]T, error) {
	session := t.sql().In(field, values)
	if len(cols) > 0 {
		session.Cols(cols...)
	}
	var vs []T
	err := session.Find(&vs)
	return vs, err
}

// 按字段批量删除
func (t *table[T]) DeleteIn(field string, values any) (int64, error) {
	return t.sql().In(field, values).Delete(new(T))
}

const PageSize = 10

func (s *Engine) QuoteIdent(name string) string { return s.engine.Quote(name) }

func extract(data any, fieldName string) any {
	ref := reflect.ValueOf(data)
	r := &ref
	if r.Kind() == reflect.Pointer {
		e := r.Elem()
		r = &e
	}
	field := r.FieldByName(fieldName).Interface()
	return field
}

// 在指定会话内分页查询并返回总数（事务内使用）
func FindAndCount(session *xorm.Session, data any, limit, page int) (int64, error) {
	if limit == 0 {
		return session.FindAndCount(data)
	}
	start := (page - 1) * limit
	totalCount, err := session.Limit(limit, start).FindAndCount(data)
	return totalCount, err
}
