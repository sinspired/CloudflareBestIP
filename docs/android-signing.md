# Android 发布签名

CI 发布 Android APK 和 AAB 时，必须使用固定的正式签名文件。不要把 debug keystore 用于正式发布，也不要在每次发版时重新生成签名。

## 1. 生成签名文件

在 Windows 上安装 JDK，确认 PowerShell 能找到 `keytool`：

```powershell
keytool -help
```

在项目根目录执行：

```powershell
keytool -genkeypair -v `
  -keystore .\CloudflareBestIP-release.p12 `
  -storetype PKCS12 `
  -alias cloudflarebestip `
  -keyalg RSA `
  -keysize 2048 `
  -validity 10000
```

按提示设置 keystore 密码和证书信息。出现 `Enter key password for <cloudflarebestip>` 时直接回车，使用与 keystore 相同的密码。这样 CI 中的 `ANDROID_KEY_PASSWORD` 与 `ANDROID_KEYSTORE_PASSWORD` 填同一个值即可。

检查签名文件和别名：

```powershell
keytool -list -v `
  -keystore .\CloudflareBestIP-release.p12 `
  -storetype PKCS12 `
  -alias cloudflarebestip
```

记下 SHA256 指纹，后续可用来核对不同版本是否使用了同一证书。

## 2. 在本地构建并验证签名

以下命令会在当前 PowerShell 会话中设置签名环境变量。密码通过安全输入读取，不会写入命令历史：

```powershell
$env:ANDROID_KEYSTORE_FILE = (Resolve-Path '.\CloudflareBestIP-release.p12').Path
$securePassword = Read-Host 'Keystore password' -AsSecureString
$password = [System.Net.NetworkCredential]::new('', $securePassword).Password
$env:ANDROID_KEYSTORE_PASSWORD = $password
$env:ANDROID_KEY_ALIAS = 'cloudflarebestip'
$env:ANDROID_KEY_PASSWORD = $password

wails3 task android:package:fat GUI_VERSION=v1.0.0
wails3 task android:bundle:fat GUI_VERSION=v1.0.0
```

上面 `v1.0.0` 只是示例，实际构建时替换成对应版本。两个任务分别生成 `bin/cloudflarebestip.apk` 和 `bin/cloudflarebestip.aab`。

验证签名：

```powershell
$apksigner = Join-Path $env:ANDROID_HOME 'build-tools\36.0.0\apksigner.bat'
& $apksigner verify --verbose --print-certs '.\bin\cloudflarebestip.apk'
jarsigner -verify -certs '.\bin\cloudflarebestip.aab'
```

APK 输出中的证书 SHA256 指纹应与 `keytool -list -v` 查到的指纹一致；AAB 应显示验证成功。验证完成后清除当前会话中的密码变量：

```powershell
Remove-Item Env:ANDROID_KEYSTORE_FILE, Env:ANDROID_KEYSTORE_PASSWORD, Env:ANDROID_KEY_ALIAS, Env:ANDROID_KEY_PASSWORD -ErrorAction SilentlyContinue
Remove-Variable password, securePassword -ErrorAction SilentlyContinue
```

## 3. 转换为 GitHub Actions Secret

在项目根目录执行以下命令，将 `.p12` 文件转为单行 Base64 并复制到剪贴板：

```powershell
$keystore = (Resolve-Path '.\CloudflareBestIP-release.p12').Path
$base64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($keystore))
Set-Clipboard -Value $base64
"Base64 已复制到剪贴板，长度：$($base64.Length)"
```

只需要对签名文件做 Base64 转换，密码不需要编码。不要把 Base64 内容写入仓库文件或打印到终端。

打开 GitHub 仓库 **Settings → Secrets and variables → Actions → New repository secret**，添加以下四项：

| Secret 名称 | 内容 |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | 上一步复制的 Base64 内容 |
| `ANDROID_KEYSTORE_PASSWORD` | 生成签名文件时设置的 keystore 密码 |
| `ANDROID_KEY_ALIAS` | `cloudflarebestip` |
| `ANDROID_KEY_PASSWORD` | 密钥密码；按上述步骤直接回车时，与 keystore 密码相同 |

CI 会解码 `.p12`、检查密码和 alias，再构建 APK/AAB 并验证签名。四项 Secret 缺少任何一项都会终止 Android Job，不会将 debug 签名包上传为正式版本。

## 4. 保管要求

- 将 `.p12` 文件和密码分别保存到安全位置，至少保留一份离线备份。
- 后续版本必须继续使用同一份签名文件；丢失签名文件可能导致已安装应用无法通过普通更新升级。
- 不要把 `.p12`、密码或 Base64 内容提交到仓库、发到聊天或写入 CI 日志。项目 `.gitignore` 已忽略 `.p12` 文件。
- 如果应用此前已经发布过，先确认旧版本的签名证书；不能直接换用新密钥。

APK 用于直接安装和分发；AAB 用于 Google Play 上传。启用 Google Play App Signing 后，上传密钥与用户最终收到的应用签名密钥可以不同。
