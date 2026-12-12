import { useEffect, useRef, useState } from "react";
import { Callout, extractThemeFromImage, FileDrop, Text } from "rootik";
import { t } from "../i18n";
import { useAppearance } from "./AppearanceProvider";
import { ImagePalette } from "./appearance";

/** Image decoding and palette extraction stay inside this WebView; only the seed is kept. */
export default function ImageTheme() {
  const { value, change } = useAppearance();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const request = useRef(0);
  useEffect(
    () => () => {
      request.current += 1;
    },
    [],
  );
  const extract = async (files: readonly File[]) => {
    const file = files[0];
    if (!file) return;
    const id = ++request.current;
    setBusy(true);
    setError(false);
    try {
      const theme = await extractThemeFromImage(file, { name: file.name });
      if (id === request.current)
        change({ palette: ImagePalette.parse(theme.seed), accent: undefined });
    } catch {
      if (id === request.current) setError(true);
    } finally {
      if (id === request.current) setBusy(false);
    }
  };
  return (
    <div className="flex flex-col gap-3" aria-busy={busy}>
      <div className="um-palette-preview flex min-h-20 flex-col justify-end gap-1 rounded-(--rk-radius-md) p-4">
        <Text weight="semibold">{value.palette?.name ?? t("Your colors, your atmosphere")}</Text>
        <Text size="xs" tone="secondary">
          {t("A flowing gradient from the theme palette")}
        </Text>
      </div>
      <FileDrop
        aria-label={t("Theme from image")}
        label={busy ? t("Extracting colors…") : t("Choose an image or drop it here")}
        hint={t("PNG, JPEG, WebP or AVIF, up to 10 MB. Only colors are saved on this device.")}
        accept="image/png,image/jpeg,image/webp,image/avif"
        maxSize={10 * 1024 * 1024}
        maxFiles={1}
        disabled={busy}
        onFilesChange={extract}
        onReject={() => setError(true)}
        rejectedLabel={t("Choose a supported image up to 10 MB.")}
        unsupportedLabel={t("Choose a supported image up to 10 MB.")}
      />
      {error && (
        <Callout tone="danger">
          {t("Could not read the image. Try another PNG, JPEG, WebP or AVIF file.")}
        </Callout>
      )}
    </div>
  );
}
