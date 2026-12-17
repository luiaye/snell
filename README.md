# snell

自用脚本合集：Snell / ShadowTLS 安装管理、BBR 配置。

## 文件说明

| 文件 | 用途 |
|---|---|
| `snell.sh` | Snell 多用户完整管理（2026-08 版，主版本）：安装/更新 snell-server、主用户初始化、子用户多开、查看配置、删除用户、重启、卸载 |
| `snell_full.sh` | 上一版多用户管理脚本，与 `snell.sh` 约 96% 相同，保留作备份，新装用 `snell.sh` |
| `snellv5` | 旧版 Snell 安装/卸载/查看/更新脚本（2026-01）。`surge` 仓库里的 `snell.sh` 是它的副本，且副本里 bbr/shadowtls 的下载链接写错了仓库名，以本仓库这份为准 |
| `shadowtls.sh` | ShadowTLS V3 安装和管理 |
| `bbr.sh` | BBR 配置 |

## 用法

下载后以 root 运行，例如：

```bash
curl -fsSL https://raw.githubusercontent.com/luiaye/snell/main/snell.sh -o snell.sh
sudo bash snell.sh
```

自用脚本，无保证，运行前先看一遍内容。
