# AGENTS.md

## Proto / Buf v2 本地生成规范（零 BSR）

- 禁止使用 `buf push`、BSR 远端插件（`remote:`）及 `.npmrc` `@buf:registry`。
- `backend/proto/**/*.proto` 禁止手写 `option go_package` 等语言 option，统一由 `backend/buf.gen*.yaml` 的 `managed: enabled: true` 管理。
- Go 插件（`protoc-gen-go`、`protoc-gen-connect-go`）通过 `backend/go.mod` 的 `tool (...)` 锁定，输出到 `backend/pkg/api/`。
- 前端插件（`@bufbuild/protoc-gen-es`）通过 `frontend/package.json` `devDependencies` 锁定，使用 `target=js+dts` + `import_extension=js`（兼容 `erasableSyntaxOnly: true`），输出到 `frontend/src/gen/`，前端通过 `@/gen/...` 导入。
- 修改 `.proto` 后执行 `cd backend && just proto`，提交前执行 `cd backend && just proto-check` 确认零漂移。
