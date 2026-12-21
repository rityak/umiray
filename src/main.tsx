import React from "react";
import ReactDOM from "react-dom/client";
import { ConfirmHost, ToastProvider } from "rootik";
import AppV2 from "./AppV2";
import AppearanceProvider from "./settings/AppearanceProvider";
import * as splash from "./splash";
import "./styles.css";

// Rootik owns the look; the application owns persistence and local UI services (D-198).
const render = () =>
  ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
    <React.StrictMode>
      <AppearanceProvider>
        <ToastProvider closeLabel="Закрыть" regionLabel="Уведомления">
          <ConfirmHost confirmLabel="Подтвердить" cancelLabel="Отмена">
            <AppV2 />
          </ConfirmHost>
        </ToastProvider>
      </AppearanceProvider>
    </React.StrictMode>,
  );

splash.step("загрузка интерфейса");
render();
