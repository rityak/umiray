// D-200. При восстановлении темы сохраняем общую плотность окна.
import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";
import { type AmbientTint, createTheme, RootikProvider } from "rootik";
import { APPEARANCE_KEY, Appearance, readAppearance } from "./appearance";

type Context = {
  value: Appearance;
  change: (patch: Partial<Appearance>) => void;
  ambient: AmbientTint;
  setAmbient: (tint: AmbientTint) => void;
};
const Context = createContext<Context | null>(null);

export function useAppearance() {
  const context = useContext(Context);
  if (!context) throw new Error("AppearanceProvider is required");
  return context;
}

export default function AppearanceProvider({ children }: { children: ReactNode }) {
  const [value, setValue] = useState(() => readAppearance(localStorage));
  const [ambient, setAmbient] = useState<AmbientTint>("neutral");
  // Multiple preferences can change before React commits; each patch sees the latest value.
  const change = useCallback((patch: Partial<Appearance>) => {
    setValue((current) => Appearance.parse({ ...current, ...patch }));
  }, []);
  useEffect(() => {
    try {
      localStorage.setItem(APPEARANCE_KEY, JSON.stringify(value));
    } catch {
      // A WebView without persistent storage can still change its appearance for this run.
    }
  }, [value]);
  const theme = useMemo(
    () =>
      value.palette
        ? createTheme(value.palette, { mode: value.mode, highContrastBg: value.pureBlack })
        : value.theme,
    [value.palette, value.theme, value.mode, value.pureBlack],
  );
  const contextValue = useMemo(
    () => ({ value, change, ambient, setAmbient }),
    [value, change, ambient],
  );
  return (
    <Context value={contextValue}>
      <RootikProvider
        className="um-theme"
        theme={theme}
        mode={value.mode}
        clarity={value.clarity}
        density="default"
        geometry="soft"
        selectPopup="custom"
        ambient={ambient}
        fontSize={value.fontSize}
        highContrastBg={value.pureBlack}
        accent={value.accent}
        style={{ height: "100%" }}
      >
        {children}
      </RootikProvider>
    </Context>
  );
}
