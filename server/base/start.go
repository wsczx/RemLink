package base

import "sync"

var testOnce sync.Once

func Start() error {
	BuildInfo()
	config = NewConfig()
	cli = NewCommand()
	cli.Parse()
	loaded, fields, err := loadConfig(cli)
	if err != nil {
		return err
	}
	config.Replace(loaded, fields)
	config.InitDirs()
	logger = NewLogger()
	logger.Init(config.Get())
	host = NewHost()
	Debug("InContainer", InContainer())
	return nil
}

func Test() {
	testOnce.Do(func() {
		BuildInfo()
		CLI()
		Cfg()
		Log().Init(GetCfg())
		HostInfo()
	})
}
