# Umiray Android Release R8/ProGuard keep rules (T-028 / S-013)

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

# gomobile / Xray JNI bindings
-keep class umirayxray.** { *; }
-keep class go.** { *; }
-dontwarn umirayxray.**
-dontwarn go.**
