# 免费节点订阅（自动更新）

GitHub Actions 每 6 小时自动拉取公开聚合源，筛日本/韩国/香港/新加坡节点，
在 runner 里用 mihomo delay 接口实测 https://cp.cloudflare.com/generate_204，
只留能通的约 40 个，组装为 subscription.yaml。

公开版只含免费公开节点，不含任何 WARP 私钥。
含 WARP 的完整版在本地用 scripts/assemble_full.py + 自己的 wgcf profile 组装，不要推到公开仓库。

规则: GEOIP,CN,DIRECT，其余走「节点选择」（默认自动优选 url-test）。
