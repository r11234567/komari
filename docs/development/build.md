# 构建面板

从干净检出开始，执行 `git submodule update --init --recursive`。Go 最低版本读 [go.mod](../../go.mod)；Web 在 Node 24 上走 npm 锁文件，协议固定为 gitlink。[CI 构建入口](../../.github/actions/build-frontend/action.yml)是发布权威：它校验面板和 Web 的协议 SHA 一致，运行安全、lint 和回归检查，构建两套独立 Vite 产物。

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
