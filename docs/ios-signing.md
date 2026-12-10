# iOS 安装说明

项目发布的 IPA 面向实体 iPhone 和 iPad。默认构建包 `CloudflareBestIP-ios-device-unsigned.ipa` 没有使用可供设备安装的开发者证书和描述文件，不能直接安装。项目不提供 Apple 开发者账号、证书或设备签名服务；签名和安装需要用户自行完成。

应用 Bundle ID：`com.sinspired.cloudflarebestip`。

## 常见安装方式

先在「设置 → 通用 → 关于本机」查看 iOS 版本，再选择适合设备的方式。

- **巨魔（TrollStore）**：适用于特定旧版系统，可持久安装 IPA，不需要传统越狱。官方支持范围为 iOS 14.0 beta 2–16.6.1、16.7 RC（20H18）和 17.0；其他版本不能使用。查看 [TrollStore 项目](https://github.com/opa334/TrollStore)及 [安装指南](https://ios.cfw.guide/installing-trollstore/)。
- **常规侧载**：使用 [AltStore](https://faq.altstore.io/altstore-classic/your-altstore)、[SideStore](https://docs.sidestore.io/docs/faq.html) 或 [Sideloadly](https://sideloadly.io/faq.html) 等工具，通过自己的 Apple ID 签名并安装 IPA。免费 Apple ID 签名通常 7 天到期，需要定期刷新；SideStore 免费账号最多同时安装 3 个应用（包含 SideStore），每 7 天最多使用 10 个 App ID。iOS 16 及以上还需要开启「设置 → 隐私与安全性 → 开发者模式」。
- **越狱设备**：已越狱的设备可参考对应系统版本的社区指南，使用 TrollHelper、软件包管理器或兼容的安装工具。越狱存在安全和稳定性风险，不建议仅为安装本应用而越狱。可先查看 [iOS Guide 设备与系统版本指南](https://ios.cfw.guide/get-started/)。

## 侧载时的注意事项

使用签名工具导入 IPA，按工具提示选择自己的 Apple ID 或证书，并生成匹配的描述文件。描述文件中的 App ID 需要与应用 Bundle ID 匹配；使用 Ad Hoc 方式时，还必须将目标设备 UDID 加入描述文件。签名完成后再安装，不要在签名后修改 IPA 内的应用文件。

IPA 的 `CFBundleShortVersionString` 和 `CFBundleVersion` 会从 GitHub Release tag 生成。例如 `v1.2.3-beta.1` 对应系统显示版本 `1.2.3`。

**提示：** 不要安装来源不明的 IPA，也不要向陌生网站提交 Apple ID、证书或描述文件。各工具的适用系统和操作步骤可能变化，请以其官方文档为准。
