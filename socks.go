package main

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// 节点上的 SOCKS 代理入口，以及「安装 / 升级时使用的下载代理」。
//
// 典型用法：香港节点能直接访问 GitHub，在它上面开一个只监听专线内网地址的 SOCKS 入口；
// 然后把「安装 / 升级代理」指向它，广州节点安装、升级 v2ray 时就经香港下载。

// socksListenAddr 返回 SOCKS 入口在节点上绑定的地址，以及别的机器连它时用的地址。
func socksListenAddr(n *Node) (bind, connect string) {
	switch n.Conf.SocksListen {
	case "internal":
		return n.InternalAddr, n.InternalAddr
	case "all":
		addr := n.PublicAddr
		if addr == "" {
			addr = n.SSHHost
		}
		return "0.0.0.0", addr
	}
	return "127.0.0.1", "127.0.0.1"
}

// socksInbound 生成节点的 SOCKS 入站；未开启时返回 nil。始终要求用户名密码，不提供 UDP。
func socksInbound(n *Node) obj {
	c := n.Conf
	if !c.SocksEnabled || c.SocksPort == 0 || c.SocksUser == "" || c.SocksPass == "" {
		return nil
	}
	bind, _ := socksListenAddr(n)
	if bind == "" {
		return nil
	}
	return obj{
		"tag": "socks-in", "listen": bind, "port": c.SocksPort, "protocol": "socks",
		"settings": obj{
			"auth": "password", "udp": false,
			"accounts": []any{obj{"user": c.SocksUser, "pass": c.SocksPass}},
		},
	}
}

// validateSocksConf 校验并补全节点的 SOCKS 入口设置。
func validateSocksConf(db *DB, n *Node, c *NodeConf) error {
	c.SocksUser = strings.TrimSpace(c.SocksUser)
	if !c.SocksEnabled {
		return nil
	}
	switch c.SocksListen {
	case "internal":
		if net.ParseIP(n.InternalAddr) == nil {
			return bad("监听内网地址需要节点先填写内网地址（必须是 IP）")
		}
	case "all", "local":
	default:
		c.SocksListen = "local"
	}
	if c.SocksPort < 1 || c.SocksPort > 65535 {
		return bad("SOCKS 端口范围 1-65535")
	}
	if c.SocksPort == statsAPIPort {
		return bad("端口 %d 已被流量统计接口占用", statsAPIPort)
	}
	for _, ch := range db.Chains {
		for _, h := range ch.Hops {
			if h.NodeID == n.ID && ch.Port == c.SocksPort {
				return bad("端口 %d 已被线路「%s」占用", c.SocksPort, ch.Name)
			}
		}
	}
	for _, u := range db.Users {
		for _, p := range u.Ports {
			if p == c.SocksPort {
				return bad("端口 %d 已分配为用户「%s」的限速专属端口", c.SocksPort, u.Name)
			}
		}
	}
	// 开放的代理必须有凭据：不填则自动生成。
	if c.SocksUser == "" {
		c.SocksUser = "proxy"
	}
	if !userRe.MatchString(c.SocksUser) {
		return bad("SOCKS 用户名只能包含字母、数字、点、下划线和连字符")
	}
	if c.SocksPass == "" {
		c.SocksPass = randHex(12)
	}
	if len(c.SocksPass) < 8 || strings.ContainsAny(c.SocksPass, " \t\r\n") {
		return bad("SOCKS 密码至少 8 位且不能包含空白字符")
	}
	return nil
}

// installProxyURL 解析「安装 / 升级代理」设置，返回 socks5h://user:pass@host:port；不使用代理时返回空串。
// targetNodeID 是要下载的节点：代理就是它自己提供的时候直连即可。后台自己下载时传空串。
func installProxyURL(db *DB, targetNodeID string) (string, string) {
	spec := db.Settings.InstallProxy
	build := func(user, pass, host string, port int) string {
		u := url.URL{Scheme: "socks5h", Host: net.JoinHostPort(host, strconv.Itoa(port))}
		if user != "" {
			u.User = url.UserPassword(user, pass)
		}
		return u.String()
	}
	switch {
	case strings.HasPrefix(spec, "node:"):
		n := db.node(strings.TrimPrefix(spec, "node:"))
		if n == nil || socksInbound(n) == nil || n.ID == targetNodeID {
			return "", ""
		}
		_, addr := socksListenAddr(n)
		if n.Conf.SocksListen == "local" || n.Conf.SocksListen == "" {
			return "", "" // 只监听本机的入口别的机器用不了
		}
		return build(n.Conf.SocksUser, n.Conf.SocksPass, addr, n.Conf.SocksPort), "节点「" + n.Name + "」的 SOCKS 入口"
	case strings.HasPrefix(spec, "exit:"):
		e := db.exit(strings.TrimPrefix(spec, "exit:"))
		if e == nil || e.Protocol != "socks" {
			return "", ""
		}
		return build(e.Username, e.Password, e.Address, e.Port), "出口代理「" + e.Name + "」"
	case spec == "custom":
		if db.Settings.InstallProxyURL != "" {
			return db.Settings.InstallProxyURL, "自定义代理"
		}
	}
	return "", ""
}

// parseProxyURL 校验自定义代理地址：socks5://[用户:密码@]地址:端口，统一成由代理解析域名的 socks5h。
func parseProxyURL(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" || (u.Scheme != "socks5" && u.Scheme != "socks5h") || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("代理地址格式应为 socks5://[用户:密码@]地址:端口")
	}
	host, port, err := net.SplitHostPort(u.Host)
	p, _ := strconv.Atoi(port)
	if err != nil || !addrRe.MatchString(host) || p < 1 || p > 65535 {
		return "", fmt.Errorf("代理地址或端口不正确")
	}
	u.Scheme, u.Path, u.RawQuery, u.Fragment = "socks5h", "", "", ""
	return u.String(), nil
}

// proxyHTTPClient 返回后台自己下载文件用的 HTTP 客户端；proxy 为空时直连。
func proxyHTTPClient(proxy string) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if proxy != "" {
		if u, err := url.Parse(proxy); err == nil {
			u.Scheme = "socks5" // Go 的 socks5 本身就把域名交给代理解析
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{Transport: tr}
}

// curlProxyConfig 生成通过标准输入传给 `curl -K -` 的配置，避免代理密码出现在进程列表里。
func curlProxyConfig(proxy string) string {
	if proxy == "" {
		return ""
	}
	return "proxy = \"" + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(proxy) + "\"\n"
}

func maskProxy(proxy string) string {
	u, err := url.Parse(proxy)
	if err != nil {
		return "代理"
	}
	return u.Host
}

func maskProxyOrEmpty(proxy string) string {
	if proxy == "" {
		return ""
	}
	return maskProxy(proxy)
}
