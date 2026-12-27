import { Label } from "@/components/ui/label"
import { renderToStaticMarkup } from "react-dom/server"
import { Download, Router, LockKeyhole } from "lucide-react"
import { NetaroLogo } from "@/components/netaro"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
} from "@/components/ui/card"
import {
  Item,
  ItemActions,
  ItemContent,
  ItemGroup,
  ItemMedia,
  ItemTitle,
} from "@/components/ui/item"

import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"

// Keep the download links usable without scripts. Only the visible state and
// its translations are sent, with no second request for a language bundle.
function Text({
  children,
  ru,
  zh,
}: {
  children: string
  ru: string
  zh: string
}) {
  return (
    <span data-ru={ru} data-zh={zh}>
      {children}
    </span>
  )
}

function GatewayName() {
  return (
    <bdi className="wrap-anywhere">
      {"{{if .Name}}{{.Name}}{{else}}"}
      <Text ru="Шлюз Netaro" zh="Netaro 网关">
        Netaro gateway
      </Text>
      {"{{end}}"}
    </bdi>
  )
}

function Downloads() {
  return (
    <>
      <CardContent>
        <span id="gateways" className="sr-only">
          <Text ru="Доступные шлюзы" zh="可用网关">
            Available gateways
          </Text>
        </span>
        <ItemGroup aria-labelledby="gateways">
          {"{{range .Links}}"}
          <Item variant="outline" role="listitem">
            <ItemMedia>
              <Router aria-hidden />
            </ItemMedia>
            <ItemContent className="min-w-0">
              <ItemTitle className="line-clamp-none text-sm">
                <GatewayName />
              </ItemTitle>
            </ItemContent>
            <ItemActions className="max-w-full flex-wrap gap-2 max-sm:w-full max-sm:[&>*]:w-full">
              <Button
                variant="outline"
                type="button"
                className="min-h-9"
                hidden
                data-profile-check=""
              >
                <Text ru="Проверить подключение" zh="检查连接">
                  Check connection
                </Text>
              </Button>
              <span
                className="order-last basis-full text-sm text-muted-foreground empty:hidden"
                role="status"
                data-profile-status=""
              />

              <Button asChild className="min-h-9">
                <a href="{{.URL}}">
                  <Download data-icon="inline-start" />
                  <Text ru="Скачать .conf" zh="下载 .conf">
                    Download .conf
                  </Text>
                  <span className="sr-only">
                    {" — "}
                    <GatewayName />
                  </span>
                </a>
              </Button>
            </ItemActions>
          </Item>
          {"{{end}}"}
        </ItemGroup>
      </CardContent>
      <CardFooter className="flex flex-col items-start gap-2">
        <p className="flex gap-2 text-muted-foreground">
          <LockKeyhole className="size-4 shrink-0" aria-hidden />
          <Text
            ru="Файл даёт доступ к VPN. Не пересылайте его и эту ссылку другим людям."
            zh="此文件可用于连接 VPN。请勿与他人分享文件或此链接。"
          >
            This file grants VPN access. Keep the file and this link private.
          </Text>
        </p>
        {"{{if .Expires}}"}
        <p>
          <Text ru="Ссылка действует до" zh="链接有效期至">
            Link expires
          </Text>{" "}
          <time className="inline-block tabular-nums" dateTime="{{.ExpiresAt}}">
            {"{{.Expires}}"}
          </time>
        </p>
        {"{{end}}"}
      </CardFooter>
    </>
  )
}

function Profiles() {
  return (
    <html lang="en" className="bg-background">
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="robots" content="noindex,nofollow" />
        <meta name="referrer" content="no-referrer" />
        <title>AmneziaWG profiles · Netaro</title>
        <link
          rel="icon"
          type="image/png"
          href="/s/assets/icons/netaro-favicon.png"
        />
        <script src="/s/assets/i18n.js" />
        <script src="/s/assets/profiles-theme.js" />
        <link rel="stylesheet" href="/s/assets/console/public/style.css" />
      </head>
      <body className="min-h-dvh bg-muted/40">
        <header className="border-b bg-background">
          <div className="mx-auto flex h-13 max-w-2xl items-center gap-2 px-4 font-semibold">
            <NetaroLogo className="w-28" />
            <div id="language-picker" className="ms-auto font-normal" hidden>
              <Label htmlFor="lang-top" className="sr-only">
                <Text ru="Язык" zh="语言">
                  Language
                </Text>
              </Label>
              <NativeSelect id="lang-top">
                <NativeSelectOption lang="en" value="en">
                  English
                </NativeSelectOption>
                <NativeSelectOption lang="ru" value="ru">
                  Русский
                </NativeSelectOption>
                <NativeSelectOption lang="zh" value="zh">
                  中文
                </NativeSelectOption>
              </NativeSelect>
            </div>
          </div>
        </header>
        <main className="mx-auto flex max-w-2xl flex-col gap-5 px-4 py-6 wrap-anywhere sm:py-10">
          <h1 className="text-2xl font-semibold tracking-tight">
            {"{{if eq .Status 404}}"}
            <Text ru="Ссылка недоступна" zh="链接不可用">
              Link unavailable
            </Text>
            {"{{else if .Status}}"}
            <Text ru="Профили временно недоступны" zh="配置文件暂时不可用">
              Profiles temporarily unavailable
            </Text>
            {"{{else}}"}
            <Text ru="Профили AmneziaWG" zh="AmneziaWG 配置文件">
              AmneziaWG profiles
            </Text>
            {"{{end}}"}
          </h1>
          <Card>
            <CardHeader>
              <CardDescription>
                {"{{if eq .Status 404}}"}
                <Text
                  ru="Проверьте адрес или запросите новую ссылку у администратора."
                  zh="请检查网址或向管理员索取新链接。"
                >
                  Check the address or ask your administrator for a new link.
                </Text>
                {"{{else if .Status}}"}
                <Text
                  ru="Не удалось загрузить профили. Повторите попытку через несколько минут."
                  zh="无法加载配置文件。请几分钟后重试。"
                >
                  Could not load the profiles. Try again in a few minutes.
                </Text>
                {"{{else if .Links}}"}
                <Text
                  ru="Скачайте файл выбранного шлюза. В AmneziaWG выберите импорт из файла и включите туннель. Затем нажмите «Проверить подключение» у этого шлюза."
                  zh="下载所选网关的文件。在 AmneziaWG 中选择从文件导入并启用隧道，然后点击该网关的“检查连接”。"
                >
                  Download the file for your gateway. In AmneziaWG, import it
                  from file and turn on the tunnel. Then select Check connection
                  for that gateway.
                </Text>
                {"{{else}}"}
                <Text
                  ru="Готовых профилей пока нет. Обновите список через несколько минут или обратитесь к администратору."
                  zh="暂无可用配置文件。请几分钟后刷新列表或联系管理员。"
                >
                  No profiles are ready yet. Refresh the list in a few minutes
                  or contact your administrator.
                </Text>
                {"{{end}}"}
              </CardDescription>
            </CardHeader>
            {"{{if .Links}}"}
            <Downloads />
            {"{{else if ne .Status 404}}"}
            <CardFooter>
              <Button asChild variant="outline">
                <a href="">
                  {"{{if .Status}}"}
                  <Text ru="Повторить попытку" zh="重试">
                    Try again
                  </Text>
                  {"{{else}}"}
                  <Text ru="Обновить список" zh="刷新列表">
                    Refresh list
                  </Text>
                  {"{{end}}"}
                </a>
              </Button>
            </CardFooter>
            {"{{end}}"}
          </Card>
        </main>
      </body>
    </html>
  )
}

export const markup = "<!doctype html>" + renderToStaticMarkup(<Profiles />)
