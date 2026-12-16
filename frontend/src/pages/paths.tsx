import { useEffect, useRef, useState } from "react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { PageHead } from "@/components/bits"
import { useApp } from "@/app-state"
import { api, ApiError } from "@/lib/api"

type BloodHoundConfig = {
  enabled: boolean
  company_id: number
  version?: string
  ui_url?: string
  message?: string
}
type ConfigState =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "unconfigured"; message: string }
  | { status: "enabled"; config: BloodHoundConfig; url: string }

// Only the exact company-scoped, server-relative entry point is accepted.
// No absolute URLs, traversal, alternate companies, query strings or fragments.
function integrationUrl(config: BloodHoundConfig, companyId: number): string {
  const expected = `/integrations/bloodhound/${companyId}/ui/`
  if (config.company_id !== companyId || config.ui_url !== expected) {
    throw new Error("Сервер вернул недопустимый URL интеграции BloodHound CE.")
  }
  return expected
}

function BloodHoundHost({ companyId, onOpenGuide }: { companyId: number; onOpenGuide: () => void }) {
  const [state, setState] = useState<ConfigState>({ status: "loading" })
  const [attempt, setAttempt] = useState(0)
  const [frameAttempt, setFrameAttempt] = useState(0)
  const [frameState, setFrameState] = useState<"loading" | "loaded" | "error">("loading")
  const [fullscreenError, setFullscreenError] = useState("")
  const container = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const controller = new AbortController()
    let active = true
    setState({ status: "loading" })
    setFrameState("loading")
    void api<BloodHoundConfig>(`/api/attack-paths/bloodhound?company_id=${companyId}`, { signal: controller.signal })
      .then((config) => {
        if (!active) return
        if (!config || typeof config.enabled !== "boolean" || config.company_id !== companyId) {
          throw new Error("Сервер вернул некорректную конфигурацию BloodHound CE.")
        }
        if (!config.enabled) {
          setState({ status: "unconfigured", message: config.message || "Интеграция BloodHound CE для этой компании не настроена." })
          return
        }
        setState({ status: "enabled", config, url: integrationUrl(config, companyId) })
      })
      .catch((cause: unknown) => {
        if (!active) return
        if (cause instanceof ApiError && cause.status === 404) {
          setState({ status: "unconfigured", message: "Серверная интеграция BloodHound CE не настроена (HTTP 404)." })
        } else {
          setState({ status: "error", message: cause instanceof Error ? cause.message : "Не удалось получить конфигурацию BloodHound CE." })
        }
      })
    return () => {
      active = false
      controller.abort()
    }
  }, [companyId, attempt])

  const retry = () => setAttempt((value) => value + 1)
  const reloadFrame = () => {
    setFrameState("loading")
    setFrameAttempt((value) => value + 1)
  }
  const fullscreen = async () => {
    setFullscreenError("")
    try {
      if (!container.current?.requestFullscreen) throw new Error("Fullscreen unavailable")
      await container.current.requestFullscreen()
    } catch {
      setFullscreenError("Полноэкранный режим недоступен. Можно открыть интеграцию отдельно.")
    }
  }

  if (state.status === "loading") return <Card><CardContent className="pt-5" role="status">Загрузка конфигурации BloodHound CE…</CardContent></Card>
  if (state.status === "error") return <Card><CardContent className="space-y-3 pt-5"><p role="alert">{state.message}</p><button className="rounded border px-3 py-2" onClick={retry}>Повторить</button></CardContent></Card>
  if (state.status === "unconfigured") return <Card><CardHeader><CardTitle>BloodHound CE не настроен</CardTitle></CardHeader><CardContent className="space-y-3"><p>{state.message}</p><p className="text-sm text-muted-foreground">Для работы необходима серверная интеграция с оригинальным BloodHound CE. Собственный граф BroSec не используется как замена.</p><button className="rounded border px-3 py-2" onClick={retry}>Проверить конфигурацию снова</button></CardContent></Card>

  return <Card>
    <CardHeader className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <CardTitle>BloodHound CE{state.config.version ? ` · ${state.config.version}` : ""}</CardTitle>
        <div className="flex flex-wrap gap-2">
          <button className="rounded border px-3 py-2" onClick={reloadFrame}>Перезагрузить</button>
          <button className="rounded border px-3 py-2" onClick={() => void fullscreen()}>На весь экран</button>
          <a className="rounded border px-3 py-2" href={state.url} target="_blank" rel="noopener noreferrer">Открыть отдельно</a>
        </div>
      </div>
      <p className="text-sm text-muted-foreground">Оригинальный BloodHound CE открывается сразу после входа в BroSec. Отдельный пароль BloodHound вводить не нужно. Профиль BloodHound находится в его левом меню — пункт Profile.</p>
      <p className="text-sm text-muted-foreground"><button type="button" className="text-primary underline" onClick={onOpenGuide}>Инструкция: как собрать домен, загрузить ZIP и какие запросы запускать</button></p>
      <p className="text-sm text-muted-foreground">Если окно пустое или содержит ошибку, перезагрузите его либо откройте отдельно.</p>
      {state.config.message && <p className="text-sm text-muted-foreground">{state.config.message}</p>}
      {frameState === "loading" && <p role="status" className="text-sm">Загрузка окна BloodHound CE…</p>}
      {frameState === "error" && <p role="alert">Браузер сообщил об ошибке загрузки окна. Перезагрузите его или откройте отдельно.</p>}
      {fullscreenError && <p role="alert" className="text-sm">{fullscreenError}</p>}
    </CardHeader>
    <CardContent>
      <div ref={container} className="h-[75vh] min-h-[500px] w-full bg-background fullscreen:h-screen fullscreen:min-h-0">
        <iframe key={`${companyId}-${frameAttempt}`} src={state.url} title={`Оригинальный BloodHound CE — компания ${companyId}`} className="h-full w-full rounded border" allowFullScreen referrerPolicy="no-referrer" onLoad={() => setFrameState("loaded")} onError={() => setFrameState("error")} />
      </div>
    </CardContent>
  </Card>
}

export function Paths() {
  const { t, companyId, setView } = useApp()
  return <div className="space-y-4">
    <PageHead title={t("path.title")} sub="Оригинальный BloodHound CE" />
    {companyId == null
      ? <Card><CardContent className="pt-5">Выберите компанию для настройки и открытия BloodHound CE.</CardContent></Card>
      : <BloodHoundHost key={companyId} companyId={companyId} onOpenGuide={() => setView("docs", "docs-paths-overview")} />}
  </div>
}
