package base

const appName = "RemLink"

type Build struct {
	Name    string
	Version string
	Commit  string
	Date    string
}

var build *Build

func SetBuild(version, commit, date string) {
	if build == nil {
		build = &Build{Name: appName, Version: "0.0.1"}
	}
	if version != "" {
		build.Version = version
	}
	build.Commit = commit
	build.Date = date
}

func AppName() string {
	return BuildInfo().Name
}

func BuildInfo() *Build {
	if build == nil {
		SetBuild("", "", "")
	}
	return build
}

func Version() string {
	return BuildInfo().Version
}

func Commit() string {
	return BuildInfo().Commit
}

func BuildDate() string {
	return BuildInfo().Date
}
