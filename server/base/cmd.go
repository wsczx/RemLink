package base

import (
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime"
	"strings"

	"github.com/skip2/go-qrcode"
	"github.com/spf13/cobra"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/xlzd/gotp"
)

type Command struct {
	passwd string
	otp    bool
	secret bool
	rev    bool
	debug  bool
	runSrv bool

	ResetAdminPassword bool
	DisableAdminOtp    bool
	EnableFakeDNS      bool

	rootCmd *cobra.Command
}

func NewCommand() *Command {
	return &Command{}
}

var cli *Command

func CLI() *Command {
	if cli == nil {
		cli = NewCommand()
		cli.initCmd()
	}
	return cli
}

func (c *Command) Parse() {
	c.initCmd()
	if err := c.rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	if !c.runSrv {
		if c.debug {
			items := GetConfigMeta()
			fmtStr := "%-18v %-20v %v\n"
			fmt.Printf(fmtStr, "Name", "Value", "Info")
			for _, v := range items {
				fmt.Printf(fmtStr, v["name"], v["data"], v["usage"])
			}
		}
		os.Exit(0)
	}
}

func (c *Command) initCmd() {
	c.rootCmd = &cobra.Command{
		Use:   "remlink",
		Short: "RemLink Secure Remote Access Gateway",
		Long:  `RemLink is a Enterprise-Grade Secure Remote Access Gateway`,
		Run: func(cmd *cobra.Command, args []string) {
			c.runSrv = true
			if c.rev {
				c.printVersion()
				os.Exit(0)
			}
		},
	}

	c.registerFlagsFromConfig()

	c.rootCmd.Flags().BoolVarP(&c.rev, "version", "v", false, "display version info")
	c.rootCmd.Flags().BoolVarP(&c.ResetAdminPassword, "reset-admin-password", "", false, "重置管理员密码为随机密码")
	c.rootCmd.Flags().BoolVarP(&c.DisableAdminOtp, "disable-admin-otp", "", false, "强制禁用管理员两步验证（OTP密钥丢失时使用）")
	c.rootCmd.Flags().BoolVarP(&c.EnableFakeDNS, "enable-fakedns", "", false, "开启 FakeDNS 功能在管理界面的可见性")
	c.rootCmd.Flags().MarkHidden("enable-fakedns")
	c.rootCmd.AddCommand(c.initToolCmd())
}

func (c *Command) registerFlagsFromConfig() {
	structType := reflect.TypeFor[ServerConfig]()
	for field := range structType.Fields() {
		name := field.Tag.Get("json")
		meta := configMetas[name]
		usage := meta.usage

		switch field.Type.Kind() {
		case reflect.String:
			defaultVal := meta.defaultVal
			if defaultVal == "defaultPwd" {
				defaultVal = ""
			}
			c.rootCmd.Flags().StringP(name, "", defaultVal, usage)
		case reflect.Int:
			var iDef int
			fmt.Sscan(meta.defaultVal, &iDef)
			c.rootCmd.Flags().IntP(name, "", iDef, usage)
		case reflect.Bool:
			c.rootCmd.Flags().BoolP(name, "", meta.defaultVal == "true", usage)
		}
	}
}

func (c *Command) initToolCmd() *cobra.Command {
	toolCmd := &cobra.Command{
		Use:   "tool",
		Short: "RemLink tool",
		Long:  `RemLink tool is a application`,
	}

	toolCmd.Flags().BoolVarP(&c.rev, "version", "v", false, "display version info")
	toolCmd.Flags().BoolVarP(&c.secret, "secret", "s", false, "generate a random jwt secret")
	toolCmd.Flags().StringVarP(&c.passwd, "passwd", "p", "", "convert the password plaintext")
	toolCmd.Flags().BoolVarP(&c.otp, "otp", "o", false, "generate a random otp secret")
	toolCmd.Flags().BoolVarP(&c.debug, "debug", "d", false, "list the config metadata")

	toolCmd.Run = func(cmd *cobra.Command, args []string) {
		c.runSrv = false

		switch {
		case c.rev:
			c.printVersion()
		case c.secret:
			s, _ := utils.RandSecret(40, 60)
			s = strings.Trim(s, "=")
			fmt.Printf("Secret: %s\n", s)
		case c.otp:
			s := gotp.RandomSecret(32)
			fmt.Printf("Otp: %s\n\n", s)
			qr, _ := qrcode.New(otpAuthURI(s), qrcode.High)
			io.WriteString(os.Stderr, qr.ToSmallString(false))
		case c.passwd != "":
			pass, _ := utils.PasswordHash(c.passwd)
			fmt.Printf("Passwd: %s\n", pass)
		case c.debug:
		default:
			fmt.Println("Using [remlink tool -h] for help")
		}
	}

	return toolCmd
}

func otpAuthURI(secret string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?issuer=%s&secret=%s", "remlink_admin", "admin@remlink", "remlink_admin", secret)
}

func (c *Command) printVersion() {
	b := BuildInfo()
	fmt.Printf("%s v%s build on %s [%s, %s] date:%s commit_id(%s)\n",
		b.Name, b.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH, b.Date, b.Commit)
}

func envKeyOf(name string) string {
	return "LINK_" + strings.ToUpper(strings.ReplaceAll(name, ".", "_"))
}

func (c *Command) readConfigRaw(name string) (raw string, explicit bool) {
	if f := c.rootCmd.Flags().Lookup(name); f != nil {
		if f.Changed {
			return f.Value.String(), true
		}
		if v, ok := os.LookupEnv(envKeyOf(name)); ok {
			return v, true
		}
		return f.DefValue, false
	}
	if v, ok := os.LookupEnv(envKeyOf(name)); ok {
		return v, true
	}
	return "", false
}
