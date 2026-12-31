port: 7890
socks-port: 7891
allow-lan: false
bind-address: '127.0.0.1'
mode: Rule
log-level: warning
ipv6: false
unified-delay: true
tcp-concurrent: true
keep-alive-idle: 15
keep-alive-interval: 15
disable-keep-alive: false
external-controller: 127.0.0.1:9090

profile:
  store-selected: true
  store-fake-ip: true

sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    HTTP:
      ports: [80, 8080-8880]
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
  skip-domain:
    - 'Mijia Cloud'
    - '+.push.apple.com'
    - '+.cn'
    - '+.sub.example.com'
    - '+.example.com'
    - 'doh.pub'

dns:
  enable: true
  ipv6: false
  cache-algorithm: arc
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - https://223.5.5.5/dns-query
    - https://doh.pub/dns-query
  nameserver-policy:
    'captive.apple.com': [223.5.5.5, 119.29.29.29]
    'connectivitycheck.gstatic.com': [223.5.5.5, 119.29.29.29]
    '+.msftconnecttest.com': [223.5.5.5, 119.29.29.29]
    '+.msftncsi.com': [223.5.5.5, 119.29.29.29]
    'doh.pub': [119.29.29.29, 223.5.5.5]
  fake-ip-filter:
    - '*.lan'
    - '*.local'
    - 'captive.apple.com'
    - 'connectivitycheck.gstatic.com'
    - '+.msftconnecttest.com'
    - '+.msftncsi.com'
    - 'doh.pub'
    - 'sub.example.com'
    - '+.sub.example.com'
    - '+.example.com'
    - 'vpn.example.com'
    - '+.ug.link'
    - 'ug.link'
    - '+.push.apple.com'
    - 'time.apple.com'
    - 'time.asia.apple.com'
    - '+.ntp.org.cn'
    - '+.pool.ntp.org'
    - 'localhost.ptlogin2.qq.com'
    - '+.srv.nintendo.net'
    - '+.stun.playstation.net'
    - 'stun.l.google.com'
    - '+.xboxlive.com'
    - '+.battlenet.com.cn'
    - '+.icbc.com.cn'
    - '+.cmbchina.com'
    - '+.ccb.com'
    - '+.abchina.com'
    - '+.boc.cn'
    - '+.bankcomm.com'
    - '+.psbc.com'
    - '+.95516.com'
    - '+.cn'
    - '+.classin.com'
    - '+.seiue.com'
    - '+.dingtalk.com'
    - '+.voovmeeting.com'
    - '+.sharepoint.cn'
    - '+.onedrive.cn'
    - '+.office365.cn'
    - '+.sharepoint.com'
    - '+.office.com'
    - '+.office365.com'
    - '+.outlook.com'
    - '+.teams.microsoft.com'
    - '+.teams.live.com'
    - '+.microsoftonline.com'
    - '+.msauth.net'
    - '+.msftauth.net'
    - 'login.live.com'
    - '+.deepseek.com'
    - '+.kimi.ai'
    - '+.kimi.com'
    - '+.doubao.com'
    - '+.volces.com'
    - '+.qwen.ai'
    - '+.taobao.com'
    - '+.tmall.com'
    - '+.alicdn.com'
    - '+.tbcdn.cn'
    - '+.taobaocdn.com'
    - '+.tbcache.com'
    - '+.alipay.com'
    - '+.alipayobjects.com'
    - '+.aliyun.com'
    - '+.mmstat.com'
    - '+.pinduoduo.com'
    - '+.pddpic.com'
    - '+.yangkeduo.com'
    - '+.hutao.com'
    - '+.amap.com'
    - '+.autonavi.com'
    - '+.cainiao.com'
    - '+.cainiao-inc.com'
    - '+.sf-express.com'
    - '+.kuaidi100.com'
    - '+.jd.com'
    - '+.jd.hk'
    - '+.360buyimg.com'
    - '+.qq.com'
    - '+.wechat.com'
    - '+.servicewechat.com'
    - '+.tenpay.com'
    - '+.qpic.cn'
    - '+.qlogo.cn'
    - '+.gtimg.com'
    - '+.gtimg.cn'
    - '+.weixin.com'
    - '+.meituan.com'
    - '+.meituan.net'
    - '+.dianping.com'
    - '+.dpfile.com'
    - '+.xiaohongshu.com'
    - '+.xhscdn.com'
    - '+.douyin.com'
    - '+.snssdk.com'
    - '+.amemv.com'
    - '+.byteimg.com'
    - '+.bytetos.com'
    - '+.bilibili.com'
    - '+.hdslb.com'
    - '+.biliapi.net'
    - '+.baidu.com'
    - '+.bdstatic.com'
    - '+.163.com'
    - '+.126.net'

rule-providers:
  awavenue-ads:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Clash.mrs"
    path: ./ruleset/awavenue-ads.mrs
    interval: 86400
  mrs-private:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/private.mrs"
    path: ./ruleset/mrs-private.mrs
    interval: 86400
  mrs-private-ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/private.mrs"
    path: ./ruleset/mrs-private-ip.mrs
    interval: 86400
  mrs-apple-cn:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/apple-cn.mrs"
    path: ./ruleset/mrs-apple-cn.mrs
    interval: 86400
  mrs-microsoft-cn:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/microsoft@cn.mrs"
    path: ./ruleset/mrs-microsoft-cn.mrs
    interval: 86400
  mrs-tencent:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/tencent.mrs"
    path: ./ruleset/mrs-tencent.mrs
    interval: 86400
  mrs-alibaba:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/alibaba.mrs"
    path: ./ruleset/mrs-alibaba.mrs
    interval: 86400
  mrs-bytedance:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/bytedance.mrs"
    path: ./ruleset/mrs-bytedance.mrs
    interval: 86400
  mrs-games-cn:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-games@cn.mrs"
    path: ./ruleset/mrs-games-cn.mrs
    interval: 86400
  mrs-cn:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs"
    path: ./ruleset/mrs-cn.mrs
    interval: 86400
  mrs-cn-ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.mrs"
    path: ./ruleset/mrs-cn-ip.mrs
    interval: 86400
  mrs-ai-noncn:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ai-!cn.mrs"
    path: ./ruleset/mrs-ai-noncn.mrs
    interval: 86400
  mrs-dev:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-dev.mrs"
    path: ./ruleset/mrs-dev.mrs
    interval: 86400
  mrs-github:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/github.mrs"
    path: ./ruleset/mrs-github.mrs
    interval: 86400
  mrs-onedrive:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/onedrive.mrs"
    path: ./ruleset/mrs-onedrive.mrs
    interval: 86400
  mrs-whatsapp:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/whatsapp.mrs"
    path: ./ruleset/mrs-whatsapp.mrs
    interval: 86400
  mrs-googlefcm:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/googlefcm.mrs"
    path: ./ruleset/mrs-googlefcm.mrs
    interval: 86400
  mrs-youtube:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/youtube.mrs"
    path: ./ruleset/mrs-youtube.mrs
    interval: 86400
  mrs-google:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/google.mrs"
    path: ./ruleset/mrs-google.mrs
    interval: 86400
  mrs-telegram:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/telegram.mrs"
    path: ./ruleset/mrs-telegram.mrs
    interval: 86400
  mrs-telegram-ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/telegram.mrs"
    path: ./ruleset/mrs-telegram-ip.mrs
    interval: 86400
  mrs-twitter:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/twitter.mrs"
    path: ./ruleset/mrs-twitter.mrs
    interval: 86400
  mrs-netflix:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/netflix.mrs"
    path: ./ruleset/mrs-netflix.mrs
    interval: 86400
  mrs-disney:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/disney.mrs"
    path: ./ruleset/mrs-disney.mrs
    interval: 86400
  mrs-geolocation-noncn:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/geolocation-!cn.mrs"
    path: ./ruleset/mrs-geolocation-noncn.mrs
    interval: 86400

proxies: ~
proxy-groups: ~
rules: ~
