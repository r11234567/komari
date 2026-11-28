# 构建面板

从干净检出开始，执行 `git submodule update --init --recursive`。Go 最低版本读 [go.mod](../../go.mod)，CI 编译器读 [.go-version](../../.go-version)。Web 使用 [.node-version](../../.node-version) 和 [.npm-version](../../.npm-version)，协议由 gitlink 固定。[CI 构建入口](../../.github/actions/build-frontend/action.yml)运行安全、lint 和回归检查。本地运行 `node scripts/build-frontend.cjs --install` 安装锁定依赖并构建两套产物；CI 和本地脚本都校验面板和 Web 的协议 SHA，并写入 `web/public/systemUI/dist/source.json`。

装好上述版本的 Go、Node 与 npm，并配置支持 CGO 的 C 编译器。从面板根目录运行：

```bash
git submodule update --init --recursive
node scripts/build-frontend.cjs --install
go build .
```

Windows 也可以运行 `scripts\dev.cmd -Mode build`；未设置 `CC` 时，此入口默认使用 `zig cc`。前端脚本分别构建两套产物，成功后整体替换旧目录，避免残留旧 chunk。管理界面的 index 指向 `/system-assets/`，默认主题的 index 指向 `/assets/`。两套目录均被 Go embed 使用；产物由构建生成。从干净检出运行 Go 构建或全量测试前，须先构建两套 Web 包。复用工作目录时，切换 Web 固定提交后也要重建。
