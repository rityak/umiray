# Umiray Android Release R8/ProGuard keep rules (T-025 / S-002)

# JNI bridge to libumiray_mobile_ffi.so
-keep class com.umiray.client.UmirayNative { *; }

# Tauri 2 Android plugin reflection (@Command, @ActivityCallback, @InvokeArg)
-keep class com.umiray.client.UmirayAndroidPlugin { *; }
-keep @app.tauri.annotation.InvokeArg class * { *; }
-keep class com.umiray.client.*Args { *; }

# Android manifest services and activities
-keep class com.umiray.client.UmirayVpnService { *; }
-keep class com.umiray.client.UmirayTileService { *; }
-keep class com.umiray.client.UmiraySubUpdateJobService { *; }
-keep class com.umiray.client.UmirayQrCaptureActivity { *; }
-keep class com.umiray.client.MainActivity { *; }

# gomobile / libbox JNI bindings
-keep class io.nekohasekai.libbox.** { *; }
-keep class go.** { *; }
-dontwarn io.nekohasekai.libbox.**
-dontwarn go.**
