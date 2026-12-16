import { useEffect, useMemo, useState } from "react"
import { Copy, Search } from "lucide-react"
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { PageHead } from "@/components/bits"
import type { WikiItem } from "@/lib/types"
import { KNOWLEDGE } from "@/lib/knowledge"
import { HANDBOOK } from "@/lib/handbook"
import { GUIDE, type GuideArticle, type GuideBlock } from "@/lib/handbook-guide"
import { technicalOf } from "@/lib/check-depth"
import { useApp } from "@/app-state"

function loadWiki() {
  if (window.BROSEC_WIKI) return Promise.resolve(window.BROSEC_WIKI)
  return new Promise<WikiItem[]>((resolve) => {
    const script = document.createElement("script")
    script.src = "/static/wiki.js?v=14"
    script.onload = () => resolve(window.BROSEC_WIKI || [])
    script.onerror = () => resolve([])
    document.body.appendChild(script)
  })
}

declare global {
  interface Window {
    BROSEC_WIKI?: WikiItem[]
  }
}

const SEV: Record<string, string> = {
  critical: "Критический",
  high: "Высокий",
  medium: "Средний",
  low: "Низкий",
  info: "Информация",
}

function sevClass(sev: string) {
  if (sev === "critical") return "bg-red-500/15 text-red-700 dark:text-red-300"
  if (sev === "high") return "bg-orange-500/15 text-orange-700 dark:text-orange-300"
  if (sev === "medium") return "bg-amber-500/15 text-amber-800 dark:text-amber-200"
  if (sev === "low") return "bg-sky-500/15 text-sky-800 dark:text-sky-200"
  return "bg-muted text-muted-foreground"
}

function articleText(article: GuideArticle) {
  return [article.title, article.summary, ...article.blocks.flatMap((block) => {
    if (block.kind === "p" || block.kind === "note" || block.kind === "code") return [block.text]
    if (block.kind === "queries") return block.items.flatMap((item) => [item.name, item.why])
    return block.items
  })].join(" ")
}

export function Docs() {
  const { t, lang, setView } = useApp()
  const guide = GUIDE[lang]
  const [items, setItems] = useState<WikiItem[]>([])
  const [query, setQuery] = useState("")
  const [group, setGroup] = useState("all")
  const [article, setArticle] = useState(() => window.location.hash.startsWith("#docs-") ? window.location.hash.slice(6) : "start")
  const [card, setCard] = useState<WikiItem | null>(null)
  const [copied, setCopied] = useState("")

  useEffect(() => {
    void loadWiki().then(setItems)
  }, [])

  const filtered = useMemo(() => {
    const wiki = items.filter((item) => item.g !== "pingcastle" && item.g !== "graph")
    const ids = new Set(wiki.map((item) => item.id))
    const articles = [...KNOWLEDGE, ...HANDBOOK]
    const extra: WikiItem[] = articles.filter((item) => !ids.has(item.id)).map((item) => ({
      id: item.id,
      title: item.title,
      text: item.what,
      g: "platform",
      what: item.what,
      impact: item.impact,
      fix: item.defense.join(" "),
      sev: item.severity,
    }))
    return [...wiki, ...extra].filter((item) => group === "all" || item.g === group)
  }, [group, items])

  const q = query.trim().toLowerCase()
  const docs = guide.articles.filter((item) => !q || articleText(item).toLowerCase().includes(q))
  const selected = docs.find((item) => item.id === article) || docs[0]

  function openArticle(id: string) {
    setArticle(id)
    window.history.replaceState({ view: "docs" }, "", `#docs-${id}`)
  }

  return (
    <div>
      <PageHead title={t("nav.docs")} sub={t("docs.lead")} />
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-3xl text-sm text-muted-foreground">Инструкция по разделам BroSec. Для путей атак откройте группу «Пути атак»: там порядок сбора SharpHound, загрузка ZIP и имена готовых запросов BloodHound.</p>
        <Button variant="secondary" onClick={() => setView("notes")}>Примечания к обновлению</Button>
      </div>
      <div className="mb-8 grid items-start gap-6 lg:grid-cols-[280px_minmax(0,1fr)]">
        <nav aria-label="Разделы документации" className="space-y-3 rounded-xl border bg-card p-3 lg:sticky lg:top-4 lg:max-h-[75vh] lg:overflow-y-auto">
          <div className="relative">
            <Search className="text-muted-foreground pointer-events-none absolute top-2 left-2.5 size-4" />
            <Input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Поиск по справочнику" aria-label="Поиск по справочнику" className="pl-8" />
          </div>
          {guide.groups.map((section) => {
            const rows = docs.filter((item) => item.group === section.id)
            if (!rows.length) return null
            return <div key={section.id}>
              <p className="px-3 py-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">{section.title}</p>
              {rows.map((item) => <button key={item.id} type="button" aria-current={selected?.id === item.id ? "page" : undefined} onClick={() => openArticle(item.id)} className={`w-full rounded-lg px-3 py-2 text-left text-sm hover:bg-muted ${selected?.id === item.id ? "bg-primary/10 font-medium text-primary" : "text-muted-foreground"}`}>{item.title}</button>)}
            </div>
          })}
          {!docs.length && <p className="p-3 text-sm">Разделы не найдены.</p>}
        </nav>
        <div className="min-w-0 rounded-xl border bg-card p-5 sm:p-8">
          {selected ? <GuideView article={selected} group={guide.groups.find((item) => item.id === selected.group)?.title || ""} docs={docs} onOpen={openArticle} /> : <p className="text-sm text-muted-foreground">По запросу нет разделов. Попробуйте другое ключевое слово.</p>}
        </div>
      </div>
      <h2 className="mb-3 text-xl font-semibold">Каталог проверок и рекомендации</h2>
      <Tabs value={group} onValueChange={setGroup}>
        <TabsList>
          <TabsTrigger value="all">{t("all")}</TabsTrigger>
          <TabsTrigger value="platform">Наши проверки</TabsTrigger>
        </TabsList>
      </Tabs>
      <div className="mt-4 grid gap-2">
        {["platform"].filter((key) => group === "all" || group === key).map((key) => (
          <WikiBlock key={key} title="Проверки платформы" items={filtered.filter((item) => item.g === key)} onOpen={setCard} />
        ))}
        {!filtered.length ? <p className="text-muted-foreground text-sm">В справочнике ничего не найдено.</p> : null}
      </div>
      <Dialog open={!!card} onOpenChange={(next) => { if (!next) setCard(null) }}>
        <DialogContent className="max-h-[85vh] overflow-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle className="flex flex-wrap items-center gap-2">
              {card?.title}
              {card?.sev ? <span className={"rounded-full px-2 py-0.5 text-xs " + sevClass(card.sev)}>{SEV[card.sev] || card.sev}</span> : null}
            </DialogTitle>
            <DialogDescription>{[card?.id, card?.family].filter(Boolean).join(" · ")}</DialogDescription>
          </DialogHeader>
          {card ? <CheckArticle item={card} copied={copied} onCopy={setCopied} /> : null}
        </DialogContent>
      </Dialog>
    </div>
  )
}

function GuideView({ article, group, docs, onOpen }: { article: GuideArticle; group: string; docs: GuideArticle[]; onOpen: (id: string) => void }) {
  const index = docs.findIndex((item) => item.id === article.id)
  const [copied, setCopied] = useState("")
  const copy = (id: string, text: string) => {
    void navigator.clipboard.writeText(text).then(() => {
      setCopied(id)
      window.setTimeout(() => setCopied((current) => current === id ? "" : current), 1500)
    })
  }
  return <article id={`docs-${article.id}`} className="space-y-5">
    <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Справочник / {group}</p>
    <h2 className="text-2xl font-semibold tracking-tight">{article.title}</h2>
    <p className="max-w-3xl text-sm leading-7 text-muted-foreground">{article.summary}</p>
    {article.blocks.map((block, number) => <GuideBlockView key={article.id + number} block={block} copied={copied} onCopy={copy} />)}
    <div className="flex flex-wrap justify-between gap-2 border-t pt-4">
      {index > 0 && <Button variant="outline" size="sm" onClick={() => onOpen(docs[index - 1].id)}>Предыдущий раздел</Button>}
      {index >= 0 && index < docs.length - 1 && <Button variant="outline" size="sm" onClick={() => onOpen(docs[index + 1].id)}>Следующий раздел</Button>}
    </div>
  </article>
}

function GuideBlockView({ block, copied, onCopy }: { block: GuideBlock; copied: string; onCopy: (id: string, text: string) => void }) {
  if (block.kind === "p") return <p className="max-w-3xl text-sm leading-7">{block.text}</p>
  if (block.kind === "note") return <aside className="max-w-3xl rounded-lg border border-amber-500/30 bg-amber-500/5 p-4 text-sm leading-6">{block.text}</aside>
  if (block.kind === "steps") return <ol className="max-w-3xl list-decimal space-y-2 pl-5 text-sm leading-6">{block.items.map((item) => <li key={item}>{item}</li>)}</ol>
  if (block.kind === "list") return <ul className="max-w-3xl list-disc space-y-2 pl-5 text-sm leading-6">{block.items.map((item) => <li key={item}>{item}</li>)}</ul>
  if (block.kind === "code") return <div className="max-w-3xl">
    <div className="mb-1 flex items-center justify-between gap-2"><p className="text-sm font-medium">{block.label}</p><Button variant="outline" size="sm" onClick={() => onCopy(block.text, block.text)}><Copy className="size-3.5" />{copied === block.text ? "Скопировано" : "Скопировать"}</Button></div>
    <pre className="overflow-x-auto rounded-lg bg-muted p-3 text-xs leading-5"><code>{block.text}</code></pre>
  </div>
  return <div className="max-w-3xl space-y-2">{block.items.map((item) => <div key={item.name} className="rounded-lg border p-3">
    <div className="flex flex-wrap items-start justify-between gap-2">
      <code className="text-sm font-medium">{item.name}</code>
      <Button variant="outline" size="sm" onClick={() => onCopy(item.name, item.name)}><Copy className="size-3.5" />{copied === item.name ? "Скопировано" : "Скопировать имя"}</Button>
    </div>
    <p className="mt-2 text-sm leading-6 text-muted-foreground">{item.why}</p>
  </div>)}</div>
}

function CheckArticle({ item, copied, onCopy }: { item: WikiItem; copied: string; onCopy: (id: string) => void }) {
  const rich = [...KNOWLEDGE, ...HANDBOOK].find((row) => row.id === item.id)
  const depth = technicalOf(item)
  const links = [...(rich?.links || []), ...depth.links.filter((link) => !(rich?.links || []).some((row) => row.href === link.href))]
  const letter = rich?.letter || `Коллеги, проверка «${item.title}» отмечена в BroSec. ${item.impact || item.text} Просьба: ${item.fix || "закрыть замечание и сообщить, когда можно перепроверить"}.`
  return (
    <div className="grid gap-4 text-sm">
      <section><h3 className="font-medium">Простым языком</h3><p className="text-muted-foreground">{rich?.what || item.what || item.text}</p></section>
      <section><h3 className="font-medium">Технически</h3><p>{depth.tech}</p></section>
      <section><h3 className="font-medium">Зачем это существует</h3><p>{rich?.why || "Параметр или программа оставлены в состоянии, которое ослабляет контроль домена."}</p></section>
      <section><h3 className="font-medium">Чем кончается</h3><p>{rich?.impact || item.impact || item.text}</p></section>
      <section>
        <h3 className="font-medium">Что передать в работу</h3>
        {rich ? <ol className="mt-1 list-decimal space-y-1 pl-5">{rich.defense.map((line) => <li key={line}>{line}</li>)}</ol> : <p>{item.fix || item.text}</p>}
      </section>
      <section className="grid gap-2">
        <h3 className="font-medium">Письмо администраторам</h3>
        <p className="bg-muted rounded-lg p-3 whitespace-pre-wrap">{letter}</p>
        <Button variant="outline" onClick={() => { void navigator.clipboard.writeText(letter).then(() => onCopy(item.id || item.title)) }}>
          {copied === (item.id || item.title) ? "Скопировано" : "Скопировать текст письма"}
        </Button>
      </section>
      <section className="grid gap-1">
        <h3 className="font-medium">Источники</h3>
        {links.map((link) => <a key={link.href} className="text-primary underline" href={link.href} target="_blank" rel="noreferrer">{link.title}</a>)}
      </section>
    </div>
  )
}

function WikiBlock({ title, items, onOpen }: { title: string; items: WikiItem[]; onOpen: (item: WikiItem) => void }) {
  if (!items.length) return null
  return (
    <Accordion type="single" collapsible>
      <AccordionItem value={title}>
        <AccordionTrigger>{title} · {items.length}</AccordionTrigger>
        <AccordionContent>
          <div className="grid gap-2 sm:grid-cols-2">
            {items.map((item) => <WikiCard key={(item.id || "") + item.title} item={item} onOpen={onOpen} />)}
          </div>
        </AccordionContent>
      </AccordionItem>
    </Accordion>
  )
}

function WikiCard({ item, onOpen }: { item: WikiItem; onOpen: (item: WikiItem) => void }) {
  return (
    <button type="button" className="hover:bg-muted/60 rounded-xl border p-3 text-left" onClick={() => onOpen(item)}>
      <div className="flex items-center justify-between gap-2">
        <code className="text-muted-foreground text-xs">{item.id}</code>
        {item.sev ? <span className={"rounded-full px-2 py-0.5 text-[11px] " + sevClass(item.sev)}>{SEV[item.sev] || item.sev}</span> : null}
      </div>
      <div className="font-medium">{item.title}</div>
      <p className="text-muted-foreground line-clamp-2 text-xs">{item.impact || item.text}</p>
    </button>
  )
}
