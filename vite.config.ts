import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { configDefaults, defineConfig } from "vitest/config";

import { version } from "./package.json";

export default defineConfig({
  // React Compiler мемоизирует компоненты сам: ручные `memo` и `useCallback` на горячих
  // местах остаются, но новое писать без них. Компонент, нарушающий правила React
  // (запись в ref во время рендера), компилятор молча пропускает — он работает как раньше.
  plugins: [react({ babel: { plugins: ["babel-plugin-react-compiler"] } }), tailwindcss()],
  // Версия клиента приезжает в окно из `package.json`: её называет отчёт диагностики,
  // и держать второе такое число в коде значило бы однажды соврать в отчёте.
  define: { __APP_VERSION__: JSON.stringify(version) },
  clearScreen: false,
  test: { exclude: [...configDefaults.exclude, "**/target/**"] },
  server: {
    host: "127.0.0.1",
    port: 1420,
    strictPort: true,
    watch: { ignored: ["**/src-tauri/target/**"] },
  },
});
