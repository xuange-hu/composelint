# composelint

**compose 文件就是隔离结束的地方。** 一行 `privileged: true`、一个挂进来的 socket、一个
`- /etc:/etc`，就把"一个容器"变成"带额外步骤的宿主机进程"。`composelint` 读这个文件，告诉你
哪些行在干这件事——带行号，带攻击者拿到了什么。

零依赖，只读一个文件，输出确定，SARIF 可直接进 GitHub code scanning。

```console
$ composelint scan .
composelint 0.3.0 · 1 files · 21 findings
tests/fixtures/docker-compose.yml
     5  E  CMP001  `privileged: true` gives the container every capability and every host device; escaping it is one `mount` away.  [api]
    14  E  CMP002  the host runtime socket is mounted (/var/run/docker.sock); whoever controls this container controls the host daemon.  [api]
    16  E  CMP003  the host filesystem root is bind-mounted into the container.  [api]
    18  E  CMP009  `DB_PASSWORD` holds a literal secret in the compose file; it lands in image config, in `docker inspect`, and in the git history.  [api]
    22  W  CMP010  postgres is published on every interface (5432:5432); it is reachable from the LAN, not just the host.  [api]

21 findings (6 error, 9 warning, 6 note) · max error
```

## 它不是什么

不是 schema 校验器：`docker compose config` 已经在做格式，`docker-compose-linter` 做得更耐心。
这里问的是另一个问题：**这个容器一旦被拿下，它够得到什么？** 端口、socket、capability、
挂载、密钥——爆炸半径，不是语法。

也不需要装 Docker，不发任何网络请求。

## 安装与使用

```bash
pip install git+https://github.com/xuange-hu/composelint
composelint scan .                          # 扫当前目录下所有 compose 文件
composelint scan . --fail-on warning        # 更严格的闸门
composelint scan . --format sarif > out.sarif
composelint rules                           # 列出 15 条规则和各自的理由
```

存量问题多的仓库也能落地：

```bash
composelint scan . --write-baseline .composelint-baseline.json --fail-on none   # 接受现状
composelint scan . --baseline .composelint-baseline.json --fail-on error        # 从此只看新增
```

指纹是"规则 + 文件 + 消息"，不含行号，格式化不会让整个 baseline 复活。

退出码：`0` 干净，`1` 命中 `--fail-on` 及以上（默认 `error`），`2` 用法或解析错误。

`examples/stack/docker-compose.yml` 是一份**能过闸门**的栈（read_only + cap_drop + secrets +
loopback 端口），`tests/fixtures/docker-compose.yml` 是故意写坏的对照，两者都进测试。

## 跑过真实文件

[docs/REAL-SCAN.md](docs/REAL-SCAN.md)：Docker、Nextcloud、Immich 四个生产级 compose 文件，
逐条给出命中与行号——Docker 官方示例里 3 处明文口令、Nextcloud 反向代理示例里 2 处挂载
runtime socket，以及这次实测暴露并修掉的一个误报（`/etc/localtime`）。

## 15 条规则

`CMP001` privileged · `CMP002` 挂载 runtime socket · `CMP003` 挂载宿主机 `/` ·
`CMP004` host 网络 · `CMP005` host PID/IPC · `CMP006` 危险 capability ·
`CMP007` 缺 no-new-privileges · `CMP008` 镜像未固定版本 · `CMP009` 明文密钥 ·
`CMP010` 数据库端口暴露到 0.0.0.0 · `CMP011` 敏感宿主机路径挂载 · `CMP012` 以 root 运行 ·
`CMP013` 无 healthcheck · `CMP014` 文件系统可写 · `CMP015` 直通设备。

分级是有依据的，不是装饰：`error` 表示拿到代码执行就能离开容器，`warning` 表示边界比看起来薄，
`note` 表示"你应该有意识地接受它"。逐条例子见 [docs/rules.md](docs/rules.md)。

## 为什么自己写 YAML 解析

PyYAML 能正确解析 compose，然后把行号全丢掉；**没有行号的结论只是传闻**。所以
[`yamlite.py`](src/composelint/yamlite.py) 是手写的 YAML 子集解析器（约 300 行，零依赖），
覆盖块映射、块序列、带引号/裸标量、流式序列、块标量和锚点。碰到不支持的结构，它报
`line 12: expected 'key: value'`，而不是对一个没读懂的文件出具"健康"结论。

## 已知边界（说清楚，不假装）

- `extends:` 与 `<<: *锚点` 合并**会**展开（同文件，以及 `extends: {file: …, service: …}`）：
  继承了 `privileged: true` 的服务就是 privileged；成环则报错而不是无限递归。
- `profiles` 被忽略：`debug` profile 下的服务照扫（这是"错在安全一侧"，但确实是错的）。
- 只读 compose 文件：`${VAR}` 从 `.env` 插进来的值看不见（裸引用已豁免，不会误报）。
- 15 条只是下限：`sysctls`、`ulimits`、`deploy.resources` 还没审。

## 舰队

`composelint` 是同一套报告格式下的一支审计器。[seclint](https://github.com/xuange-hu/seclint)
用一条命令跑多支引擎，并把"互不认识的引擎命中同一行"标出来——先读那一行。

MIT，见 [LICENSE](LICENSE)。