package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/sinspired/CloudflareBestIP/internal/engine"
)

func main() {
	opts := engine.DefaultOptions()
	flag.StringVar(&opts.DirectIP, "ip", opts.DirectIP, "直接检测 IP 地址，多个地址用逗号分隔")
	flag.StringVar(&opts.File, "file", opts.File, "IP 地址文件（*.txt 或 *.zip）")
	flag.StringVar(&opts.OutputFile, "outfile", opts.OutputFile, "输出文件名称")
	flag.IntVar(&opts.DefaultPort, "port", opts.DefaultPort, "默认端口")
	flag.IntVar(&opts.MaxThreads, "max", opts.MaxThreads, "延迟检测最大并发数")
	flag.IntVar(&opts.SpeedTestThreads, "speedtest", opts.SpeedTestThreads, "下载测速并发数，0 表示禁用测速")
	flag.Float64Var(&opts.SpeedLimit, "speedlimit", opts.SpeedLimit, "最低下载速度（MB/s）")
	flag.StringVar(&opts.SpeedTestURL, "url", opts.SpeedTestURL, "测速文件地址")
	flag.StringVar(&opts.SNIDomain, "sni", opts.SNIDomain, "自定义 TLS SNI 域名（只填写主机名）")
	flag.StringVar(&opts.HTTPHost, "host", opts.HTTPHost, "自定义 HTTP Host（留空时使用 SNI 域名）")
	flag.StringVar(&opts.ProbePath, "path", opts.ProbePath, "自定义域名探测路径（例如 / 或 /ws）")
	flag.IntVar(&opts.TCPAttempts, "tcp-attempts", opts.TCPAttempts, "TCP 连通性采样次数（1-10）")
	flag.IntVar(&opts.SpeedTestRounds, "speed-rounds", opts.SpeedTestRounds, "下载测速轮数，最终取中位数（1-5）")
	flag.BoolVar(&opts.EnableTLS, "tls", opts.EnableTLS, "是否启用 TLS")
	flag.Float64Var(&opts.MultipleNum, "mulnum", opts.MultipleNum, "多协程测速补偿系数")
	flag.IntVar(&opts.TCPLimit, "tcplimit", opts.TCPLimit, "TCP 平均延迟上限（ms）")
	flag.IntVar(&opts.HTTPLimit, "httplimit", opts.HTTPLimit, "HTTP 延迟上限（ms）")
	flag.Float64Var(&opts.LossLimit, "losslimit", opts.LossLimit, "TCP 丢包率上限（0-1）")
	flag.IntVar(&opts.CIDRSamples, "cidr-samples", opts.CIDRSamples, "候选 IP 上限为 0 时，每个内置 CIDR 网段的抽样数")
	flag.StringVar(&opts.Countries, "country", opts.Countries, "保留国家代码（两位）或 Cloudflare POP 数据中心代码（三位），逗号分隔；任一匹配即保留，留空表示全部")
	flag.StringVar(&opts.ExcludedCountries, "not", opts.ExcludedCountries, "排除国家代码（两位）或 Cloudflare POP 数据中心代码（三位），逗号分隔；任一匹配即排除")
	flag.BoolVar(&opts.DownloadIPLib, "iplib", opts.DownloadIPLib, "检查并下载所有 IP 库")
	flag.StringVar(&opts.Domain, "domain", opts.Domain, "数据上传地址")
	flag.StringVar(&opts.Token, "token", opts.Token, "数据上传 Token")
	flag.IntVar(&opts.RequestNum, "num", opts.RequestNum, "测速打标目标数量")
	flag.IntVar(&opts.AvailableTargets, "available-targets", opts.AvailableTargets, "可用目标数量（0 表示不限）")
	flag.IntVar(&opts.MaxCandidates, "max-candidates", opts.MaxCandidates, "本次最多检测的 IP 数（0 表示不限总量）")
	flag.BoolVar(&opts.DownloadTestAll, "dlall", opts.DownloadTestAll, "对所有延迟合格 IP 测速")
	flag.StringVar(&opts.IPInfoAPIKey, "api", opts.IPInfoAPIKey, "ipapi.is API Key，支持逗号分隔多个 Key")
	flag.StringVar(&opts.IPInfoAPIKeyProxyCheck, "proxycheck-key", opts.IPInfoAPIKeyProxyCheck, "proxycheck.io API Key")
	flag.StringVar(&opts.IPInfoAPIKeyIPLocate, "iplocate-key", opts.IPInfoAPIKeyIPLocate, "iplocate.io API Key")
	flag.StringVar(&opts.IPInfoAPIKeyIPData, "ipdata-key", opts.IPInfoAPIKeyIPData, "ipdata.co API Key")
	flag.BoolVar(&opts.CheckGPT, "gpt", opts.CheckGPT, "检测 IP 是否可用于 ChatGPT")
	flag.Parse()

	// Only ask for the optional compensation factor when the user explicitly
	// requested a high speed-test concurrency. The new default of 10 should not
	// unexpectedly introduce an interactive prompt in otherwise default runs.
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "speedtest" {
			opts.PromptSpeedTestCompensation = true
		}
	})
	opts.Interactive = true
	if _, err := engine.Run(context.Background(), opts, os.Stdout, nil); err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}
