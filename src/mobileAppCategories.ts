import { t } from "./i18n";
import type { InstalledAppInfo } from "./v2Api";

export type AppCategoryId =
  | "messengers"
  | "ai"
  | "media"
  | "banks"
  | "ru_services"
  | "google"
  | "browsers"
  | "games"
  | "other"
  | "system";

export interface AppCategoryMeta {
  id: AppCategoryId;
  title: string;
  order: number;
}

export const APP_CATEGORIES: readonly AppCategoryMeta[] = [
  { id: "messengers", title: t("Messengers & social", undefined, "ru"), order: 1 },
  { id: "ai", title: t("AI", undefined, "ru"), order: 2 },
  { id: "media", title: t("Media & players", undefined, "ru"), order: 3 },
  { id: "banks", title: t("Banks & finance", undefined, "ru"), order: 4 },
  { id: "ru_services", title: t("Russian services & shopping", undefined, "ru"), order: 5 },
  { id: "google", title: t("Google services", undefined, "ru"), order: 6 },
  { id: "browsers", title: t("Browsers", undefined, "ru"), order: 7 },
  { id: "games", title: t("Games", undefined, "ru"), order: 8 },
  { id: "other", title: t("Other apps", undefined, "ru"), order: 9 },
  { id: "system", title: t("System apps", undefined, "ru"), order: 10 },
];

const CATEGORY_RULES: ReadonlyArray<{
  id: Exclude<AppCategoryId, "other" | "system">;
  pkgRe: RegExp;
  labelRe: RegExp;
}> = [
  {
    id: "ai",
    pkgRe:
      /(openai|chatgpt|anthropic|claude|perplexity|deepseek|bard|gemini|character\.ai|poe\.app|x\.ai|grok|midjourney|copilot|gigachat|qwen|mistral|huggingface|replika|notion\.ai)/i,
    labelRe:
      /(chatgpt|openai|claude|gemini|perplexity|deepseek|copilot|grok|midjourney|character\.ai|gigachat|qwen|нейросет)/i,
  },
  {
    id: "messengers",
    pkgRe:
      /(telegram|ayugram|nekogram|forkgram|exteragram|plus\.messenger|whatsapp|discord|signal|viber|viber|im\.vector|element|slack|skype|teams|tamtam|oneme\.app|instagram|barcelona|threads|twitter|x\.android|musically|tiktok|reddit|facebook|orca|vkontakte|vk\.im|odnoklassniki|snapchat|pinterest|linkedin|bsky|mastodon|icq|wechat|line\.android)/i,
    labelRe:
      /(telegram|телеграм|ayugram|nekogram|whatsapp|discord|signal|viber|element|slack|teams|instagram|threads|twitter|tiktok|reddit|facebook|вконтакте|\bvk\b|одноклассники|snapchat|pinterest|linkedin|bluesky|мессенджер|\bmax\b)/i,
  },
  {
    id: "media",
    pkgRe:
      /(youtube|revanced|newpipe|libretube|twitch|spotify|netflix|soundcloud|apple\.android\.music|yandex\.music|kinopoisk|vk\.music|mts\.music|zvuk|wink|ivi\.client|okko|tnt\.premier|start\.ru|rutube|kick\.mobile|plexapp|jellyfin|kodi|videolan|vlc|mxtech|mpv|poweramp|aimp|neutron|audible|shazam|antennapod|pocketcasts|exoplayer|musicplayer|videoplayer)/i,
    labelRe:
      /(youtube|ютуб|revanced|twitch|spotify|netflix|soundcloud|apple music|кинопоиск|музыка|music|wink|иви|okko|rutube|kick|plex|jellyfin|kodi|vlc|mx player|mpv|poweramp|aimp|shazam|плеер|player|подкаст|podcast|радио|radio|видео|video|кино)/i,
  },
  {
    id: "browsers",
    pkgRe:
      /(android\.chrome|chrome\.beta|chrome\.dev|chrome\.canary|firefox|fenix|mozilla|brave\.browser|opera\.browser|opera\.mini|opera\.gx|microsoft\.emmx|vivaldi|duckduckgo|torproject|cromite|bromite|kiwibrowser|arc\.mobile|yandex\.browser|sbrowser|mi\.globalbrowser|mark\.via|mull|waterfox|whale|ucmobile|browser)/i,
    labelRe:
      /(chrome|firefox|brave|opera|edge|vivaldi|duckduckgo|tor browser|cromite|kiwi|браузер|browser|интернет|internet)/i,
  },
  {
    id: "banks",
    pkgRe:
      /(sberbank|sbol|tinkoff|tbank|alfabank|vtb24|vtb\.|ozon\.bank|yandex\.bank|raiffeisen|gazprombank|sovcom|halva|pochtabank|mtsbank|psbank|rshb|uralsib|rosbank|akbars|tochka|openbank|homecredit|rencredit|yoomoney|qiwi|mirpay|nspk\.sbpay|paypal|transferwise|revolut|binance|bybit|okinc|okx|tonkeeper|wallet\.crypto|metamask|exodus|bcs\.|finam)/i,
    labelRe:
      /(сбер|sber|т-банк|тинькофф|t-bank|tinkoff|альфа|alfa|втб|vtb|райффайзен|газпромбанк|совкомбанк|халва|почта банк|мтс банк|псб|россельхоз|уралсиб|росбанк|ак барс|точка|сбп|юmoney|мир pay|paypal|wise|revolut|binance|bybit|okx|tonkeeper|trust wallet|metamask|кошелёк|кошелек|wallet|инвестиц|банк|bank|пэй|\bpay\b)/i,
  },
  {
    id: "ru_services",
    pkgRe:
      /(rostel|gosuslugi|nalog\.ru|russianpost|pochta\.ru|ozon\.app|wildberries|avito|ru\.yandex\.|dublgis|2gis|samokat|sbermarket|kuper|deliveryclub|vkusvill|pyaterochka|magnit|perekrestok|lenta|sportmaster|dns\.shop|mvideo|eldorado|citilink|rzd\.|aeroflot|pobeda|s7\.|tutu\.|ostrovok|sutochno|mts\.|megafon|beeline|tele2|yota|rt\.ru|domru|mos\.ru|emias|cian|domclick|auto\.ru|drom\.ru|wildberries|lamoda|detmir|letu|goldapple|kufar|cdek|boxberry)/i,
    labelRe:
      /(госуслуги|налоги|почта россии|ozon|озон|wildberries|вайлдберриз|авито|avito|яндекс|yandex|2гис|2gis|самокат|купер|деливери|вкусвилл|пятёрочка|пятерочка|магнит|перекрёсток|перекресток|лента|спортмастер|днс|м\.видео|эльдорадо|ситилинк|ржд|аэрофлот|победа|туту|островок|мтс|мегафон|билайн|tele2|\bt2\b|yota|ростелеком|мос\.ру|емиас|циан|домклик|авто\.ру|дром|сдэк|cdek|золотое яблоко)/i,
  },
  {
    id: "google",
    pkgRe:
      /(^com\.google\.|android\.gm$|android\.apps\.docs|android\.apps\.maps|android\.apps\.photos|android\.apps\.tachyon|android\.calendar|android\.keep|android\.apps\.translate|android\.apps\.authenticator|android\.apps\.adm|android\.vending|android\.videos|android\.googlequicksearchbox|android\.projection\.gearhead)/i,
    labelRe:
      /(^google\b|gmail|play маркет|play store|google диск|google фото|google карты|google переводчик|authenticator|android auto|гугл)/i,
  },
  {
    id: "games",
    pkgRe:
      /(valvesoftware|epicgames|xbox|playstation|scee\.psxandroid|nvidia\.geforcenow|play\.games|roblox|mojang|minecraft|mihoyo|hoyoverse|supercell|tencent\.ig|pubg|activision|callofduty|axlebolt|standoff|mobile\.legends|riotgames|ea\.gp|garena|chess|lichess|kiloo|zynga|king\.candy|rovio|gameloft|wargaming|gaijin)/i,
    labelRe:
      /(steam|epic games|xbox|playstation|geforce now|play игры|roblox|minecraft|genshin|honkai|zenless|brawl stars|clash|pubg|call of duty|standoff|mobile legends|wild rift|chess|lichess|игр|game)/i,
  },
];

export function classifyApp(app: InstalledAppInfo): AppCategoryId {
  if (app.is_system) return "system";
  const pkg = app.package_name;
  const label = app.label;
  for (const rule of CATEGORY_RULES) {
    if (rule.pkgRe.test(pkg) || rule.labelRe.test(label)) {
      return rule.id;
    }
  }
  return "other";
}

export interface AppGroupSection {
  id: AppCategoryId;
  title: string;
  apps: InstalledAppInfo[];
  selectedCount: number;
}

export interface GroupedAppsResult {
  groups: AppGroupSection[];
  hiddenSystemMatches: number;
  totalSystemCount: number;
  totalVisibleCount: number;
}

export function groupAppsForPicker(
  apps: readonly InstalledAppInfo[],
  query: string,
  showSystem: boolean,
  onlySelected: boolean,
  selectedSet: ReadonlySet<string>,
): GroupedAppsResult {
  const q = query.trim().toLowerCase();
  const buckets = new Map<AppCategoryId, InstalledAppInfo[]>();
  let totalSystemCount = 0;
  let hiddenSystemMatches = 0;

  for (const app of apps) {
    const isSys = Boolean(app.is_system);
    if (isSys) totalSystemCount++;

    const isSel = selectedSet.has(app.package_name);
    if (onlySelected && !isSel) continue;

    const matchesQuery =
      !q ||
      app.label.toLowerCase().includes(q) ||
      app.package_name.toLowerCase().includes(q);

    if (!matchesQuery) continue;

    if (isSys && !showSystem) {
      if (q) hiddenSystemMatches++;
      continue;
    }

    const cat = classifyApp(app);
    const list = buckets.get(cat);
    if (list) {
      list.push(app);
    } else {
      buckets.set(cat, [app]);
    }
  }

  const groups: AppGroupSection[] = [];
  let totalVisibleCount = 0;

  for (const meta of APP_CATEGORIES) {
    const list = buckets.get(meta.id);
    if (!list || list.length === 0) continue;
    list.sort((a, b) => {
      const as = selectedSet.has(a.package_name) ? 0 : 1;
      const bs = selectedSet.has(b.package_name) ? 0 : 1;
      if (as !== bs) return as - bs;
      return a.label.localeCompare(b.label, "ru");
    });
    const selectedCount = list.reduce(
      (acc, item) => acc + (selectedSet.has(item.package_name) ? 1 : 0),
      0,
    );
    totalVisibleCount += list.length;
    groups.push({
      id: meta.id,
      title: meta.title,
      apps: list,
      selectedCount,
    });
  }

  return {
    groups,
    hiddenSystemMatches,
    totalSystemCount,
    totalVisibleCount,
  };
}
