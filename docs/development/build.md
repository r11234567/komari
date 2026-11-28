# 构建面板

从干净检出开始，执行 `git submodule update --init --recursive`。Go 最低版本读 [go.mod](../../go.mod)，CI 编译器读 [.go-version](../../.go-version)。Web 使用 [.node-version](../../.node-version) 和 [.npm-version](../../.npm-version)，协议由 gitlink 固定。[CI 构建入口](../../.github/actions/build-frontend/action.yml)运行安全、lint 和回归检查。本地运行 `node scripts/build-frontend.cjs --install` 安装锁定依赖并构建两套产物；CI 和本地脚本都校验面板和 Web 的协议 SHA，并写入 `web/public/systemUI/dist/source.json`。

使用 Bash（Windows 可使用 Git Bash 或 WSL），从面板根执行以下命令：

```bash
git submodule update --init --recursive
(
  cd third_party/komari-web
  npm ci
  npm run build:system
)
# 先备份或移走已有目录，在干净构建目录复制结果
mkdir -p web/public/systemUI/dist
cp -R third_party/komari-web/dist/. web/public/systemUI/dist/
(
  cd third_party/komari-web
  npm run build
)
mkdir -p web/public/bundledThemes/default/dist
cp -R third_party/komari-web/dist/. web/public/bundledThemes/default/dist/
cp third_party/komari-web/komari-theme.json web/public/bundledThemes/default/
go build .
```

不要把公开主题和管理站 ZIP 混用。重新构建必须从空产物目录开始，避免复制时保留旧 hash chunk。管理界面的 index 指向 `/system-assets/`，默认主题的 index 指向 `/assets/`。两套目录均被 Go embed 使用。
