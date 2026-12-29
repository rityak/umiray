/**
 * Иконки сервисов для категорий маршрутизации (перенесены из `jaywehosl/qd`,
 * см. атрибуцию в `src/assets/services/NOTICE`).
 */

const iconAssets = import.meta.glob("./assets/services/*.{png,svg}", {
  eager: true,
  import: "default",
}) as Record<string, string>;

export interface ServiceIcon {
  src: string;
  night?: string;
  mono: boolean;
}

export function serviceIconOf(id: string): ServiceIcon | undefined {
  const at = (tail: string) => iconAssets[`./assets/services/${id}${tail}`];
  const mono = at(".mono.svg");
  const src = mono ?? at(".svg") ?? at(".png");
  return src ? { src, night: at(".night.svg") ?? at(".night.png"), mono: Boolean(mono) } : undefined;
}
