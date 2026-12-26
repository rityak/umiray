import React, { lazy, Suspense } from "react";
import ReactDOM from "react-dom/client";
import { ConfirmHost, ToastProvider } from "rootik";
import { t } from "./i18n";
import AppearanceProvider from "./settings/AppearanceProvider";
import * as splash from "./splash";
import "./styles.css";

const DesktopAppV2 = lazy(() => import("./AppV2"));
const MobileAppV2 = lazy(() => import("./MobileAppV2"));

function isAndroidUi(): boolean {
  if (typeof window === "undefined") return false;
  const params = new URLSearchParams(window.location.search);
  if (params.get("mobile") === "1") return true;
  if (params.get("desktop") === "1") return false;
  return /Android/i.test(navigator.userAgent);
}

// Rootik owns the look; the application owns persistence and local UI services (D-198).
// На Android лениво загружается только лёгкая оболочка MobileAppV2 без тяжёлых ПК-модулей.
const ANDROID_UI = isAndroidUi();
if (ANDROID_UI && typeof document !== "undefined") {
  document.documentElement.dataset.platform = "android";
}
const RootShell = ANDROID_UI ? MobileAppV2 : DesktopAppV2;

const render = () =>
  ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
    <React.StrictMode>
      <AppearanceProvider>
        <ToastProvider
          position={ANDROID_UI ? "top-right" : "bottom-right"}
          closeLabel={t("Close notification", undefined, "ru")}
          regionLabel={t("Notifications", undefined, "ru")}
        >
          <ConfirmHost confirmLabel={t("Confirm", undefined, "ru")} cancelLabel={t("Cancel", undefined, "ru")}>
            <Suspense fallback={null}>
              <RootShell />
            </Suspense>
          </ConfirmHost>
        </ToastProvider>
      </AppearanceProvider>
    </React.StrictMode>,
  );

splash.step(t("loading interface", undefined, "ru"));
render();
