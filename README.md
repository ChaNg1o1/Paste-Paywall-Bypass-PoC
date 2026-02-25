# Paste Paywall Bypass PoC


## 快速演示

```bash
cd ~/Downloads/paste_bypass_poc
./demo.sh              # 重签名 + 编译 + 启动
./demo.sh --run-only   # 跳过重签名/编译，直接启动
./demo.sh --clean      # 清理测试文件
```
## 文件结构

| 文件 | 描述 |
|------|------|
| `demo.sh` | **演示脚本** — 重签名 + 编译 + 启动 |
| `paste_bypass.m` | 完整 bypass dylib 源码 |
| `paste_bypass.dylib` | 预编译 dylib (arm64) |

## 攻击链

![攻击链](flow.svg)


## 关键发现

1. **在生产版本中残留 `DebugLicenseProvider`** — 包含 `isLicenseValid` 布尔字段，可直接内存写入
2. **`AppDelegate.isInitialized` 无完整性校验** — 固定偏移的纯布尔值，可直接设置
3. **`applicationShouldHandleReopen:` 可作为绕过入口** — 标准 macOS dock 点击处理器会创建 MainWindowController
4. **Hardened Runtime 是唯一的障碍** — ad-hoc 重签名后所有运行时攻击畅通无阻
5. **无反调试/反篡改机制** — 无 Frida 检测、无调试器检测、无完整性校验
6. **ObjC/Swift 运行时完全暴露** — 所有类名和 ivar 偏移可通过 Ghidra 静态获取
7. **`viewDidLoad` swizzle 需要 `class_addMethod`** — 直接 `method_setImplementation` 会污染 NSViewController 基类

## 二进制分析数据

| 类 | 大小 | 关键偏移 |
|----|------|---------|
| AppDelegate | 88 bytes | appCoordinator=72, isInitialized=80 |
| AppCoordinator | 368 bytes | mainWindowController=168 (0xA8) |
| OnboardingPresenterImpl | 32 bytes | windowController=8, onClose=16 |
| MainWindowController | 152 bytes | init/initWithWindow: 均为 trap |
| DebugLicenseProvider | 40 bytes | isLicenseValid=32 |