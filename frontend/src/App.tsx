import {
  useMemo,
  useRef,
  useState,
  useEffect,
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
  type ReactNode,
} from 'react'
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  BadgeCheck,
  BookOpen,
  Boxes,
  Braces,
  CalendarClock,
  Check,
  ChevronRight,
  CircleHelp,
  ClipboardCheck,
  Clock3,
  Code2,
  Database,
  ExternalLink,
  File,
  FileCode2,
  FileJson2,
  FileText,
  Fingerprint,
  Globe2,
  Hash,
  Inbox,
  Info,
  Layers3,
  Link2,
  ListChecks,
  LockKeyhole,
  LogOut,
  Mail,
  Network,
  Paperclip,
  FolderOpen,
  Save,
  Trash2,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Upload,
  Waypoints,
  X,
} from 'lucide-react'

type Page = 'dashboard' | 'cases' | 'analyze' | 'results' | 'guide' | 'library'

type AuthStatus = {
  configured: boolean
  authenticated: boolean
  recovery_configured: boolean
  google_linked: boolean
}
type GoogleConfig = { google_enabled: boolean; google_client_id: string; hosted_demo: boolean }
type SavedCase = {
  id: string
  filename: string
  format: string
  size_bytes: number
  sha256: string
  processed_at_utc: string
  current_stage: number
  created_at: number
  updated_at: number
}

type Indicator = {
  value: string
  source: string
  classification: string
  format?: string
}

type AnalysisResult = {
  evidence: {
    filename: string
    format: string
    size_bytes: number
    sha256: string
    processed_at_utc: string
    classification: string
  }
  summary: {
    indicator_count: number
    attachment_count: number
    field_count: number
  }
  identity: Record<string, string[]>
  fields: {
    name: string
    value: unknown
    source: string
    classification: string
    path?: string
  }[]
  indicators: Record<string, Indicator[]>
  attachments: {
    filename: string
    extension: string
    mime_type: string
    size_bytes: number
    sha256: string
    executed: boolean
    classification: string
  }[]
  mime_parts: {
    part: number
    content_type: string
    disposition: string | null
    filename: string | null
    size_bytes: number
    content_id: string | null
    classification: string
  }[]
  timeline: {
    event: string
    original: string
    utc: string | null
    source: string
    classification: string
    note?: string
  }[]
  correlations: {
    type: string
    indicator_type?: string
    value?: string
    url?: string
    domain?: string
    sources: string[]
    justification: string
    classification: string
  }[]
  suggested_sources: Record<string, string[]>
  authentication?: {
    mechanism: string
    result: string
    header: string
    context: string
    classification: string
  }[]
  alerts: {
    title: string
    detail: string
    classification: string
  }[]
  limitations: string[]
}

const nav: { id: Page; label: string; hint: string }[] = [
  {
    id: 'dashboard',
    label: 'Visão geral',
    hint: 'Resumo da sessão',
  },
  { id: 'cases', label: 'Casos salvos', hint: 'Progresso local' },
  {
    id: 'analyze',
    label: 'Nova análise',
    hint: 'EML ou JSON',
  },
  {
    id: 'results',
    label: 'Resultados',
    hint: 'Evidência atual',
  },
  {
    id: 'guide',
    label: 'Guia de investigação',
    hint: 'Fluxo em oito etapas',
  },
  {
    id: 'library',
    label: 'Biblioteca OSINT',
    hint: 'Fontes para consulta manual',
  },
]

const labels: Record<string, string> = {
  emails: 'E-mails',
  domains: 'Domínios',
  urls: 'URLs',
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  hashes: 'Hashes',
  dates: 'Datas',
}

const stages = [
  {
    name: 'Recepção',
    subtitle: 'Identificar e inventariar',
    icon: Inbox,
    goal: 'Registrar o material recebido e as circunstâncias de entrega.',
    steps: [
      'Atribua um identificador único à evidência.',
      'Registre nome, formato, tamanho, origem e responsável pela entrega.',
      'Anote data, horário e circunstâncias sem modificar o original.',
      'Crie o inventário e registre lacunas de procedência.',
    ],
    caution:
      'O nome do arquivo ou seu conteúdo declarado não comprovam origem nem autenticidade.',
  },
  {
    name: 'Preservação',
    subtitle: 'Manter integridade e rastreabilidade',
    icon: LockKeyhole,
    goal:
      'Preservar o original e documentar cada cópia e movimentação.',
    steps: [
      'Mantenha o arquivo original em local controlado.',
      'Crie uma cópia de trabalho separada.',
      'Calcule SHA-256 antes da análise e registre o resultado.',
      'Documente datas, responsáveis, ferramentas e transferências.',
    ],
    command: 'Get-FileHash arquivo.eml -Algorithm SHA256',
    caution:
      'Hash confirma igualdade entre conteúdos comparados; não prova autoria ou veracidade.',
  },
  {
    name: 'Triagem',
    subtitle: 'Extrair sem executar',
    icon: Search,
    goal:
      'Identificar elementos técnicos sem interagir com conteúdo suspeito.',
    steps: [
      'Examine cabeçalhos, remetentes, destinatários e autenticação declarada.',
      'Identifique MIME, textos, anexos, URLs, domínios e IPs.',
      'Registre a origem de cada indicador.',
      'Não abra links, não carregue imagens remotas e não execute anexos.',
    ],
    caution:
      'PASS em cabeçalho é valor observado e não prova legitimidade.',
  },
  {
    name: 'Enriquecimento',
    subtitle: 'Consultar fontes externas manualmente',
    icon: Globe2,
    goal: 'Adicionar contexto temporal e técnico aos indicadores.',
    steps: [
      'Escolha uma fonte adequada ao indicador.',
      'Faça a consulta manualmente, fora do Red Owl.',
      'Registre indicador, fonte, resultado, horário UTC e método.',
      'Anote limitações e preserve respostas originais.',
    ],
    caution:
      'Ausência de registro ou detecção não demonstra ausência de atividade. O Red Owl não envia indicadores.',
  },
  {
    name: 'Conteúdo',
    subtitle: 'Examinar conteúdo e referências legítimas',
    icon: FileCode2,
    goal:
      'Comparar o conteúdo preservado com referências confiáveis e históricas.',
    steps: [
      'Examine textos, formulários, logotipos e procedimentos.',
      'Compare com referências legítimas e indique as datas.',
      'Use capturas históricas quando disponíveis e registre lacunas.',
      'Separe observação visual de interpretação.',
    ],
    caution:
      'Reconstrução manual ou captura parcial não é reprodução forense completa.',
  },
  {
    name: 'Correlação',
    subtitle: 'Relacionar somente o que os dados sustentam',
    icon: Waypoints,
    goal:
      'Unificar entidades, remover duplicidades e organizar eventos no tempo.',
    steps: [
      'Normalize indicadores sem apagar o valor original.',
      'Identifique repetições e relações explícitas, como URL e hostname.',
      'Compare datas, infraestrutura e recursos compartilhados com cautela.',
      'Registre justificativa e origem de cada ligação.',
    ],
    caution:
      'Compartilhar hospedagem, IP ou serviço popular não prova operador comum.',
  },
  {
    name: 'Validação',
    subtitle: 'Confirmar e documentar divergências',
    icon: ClipboardCheck,
    goal:
      'Comparar fontes e classificar o alcance de cada achado.',
    steps: [
      'Repita consultas quando necessário e preserve horários.',
      'Diferencie dados históricos de consultas atuais.',
      'Registre divergências sem resolvê-las por suposição.',
      'Classifique como confirmado, divergente ou inconclusivo, com justificativa.',
    ],
    caution:
      'Múltiplos motores em um agregador não são necessariamente fontes independentes.',
  },
  {
    name: 'Relatório',
    subtitle: 'Apresentar fatos, inferências e limites',
    icon: FileText,
    goal:
      'Produzir relato reproduzível e compreensível por outra pessoa.',
    steps: [
      'Inclua inventário, hashes, cadeia de custódia e metodologia.',
      'Apresente indicadores com procedência e contexto.',
      'Organize linha do tempo, correlações e validação.',
      'Separe fatos, dados externos, inferências e hipóteses.',
      'Declare limitações e consultas que não foram realizadas.',
    ],
    caution:
      'Análise automatizada não substitui interpretação humana nem constitui laudo pericial.',
  },
]

const tools = [
  [
    'Mozilla Thunderbird',
    'Visualização e análise local de e-mails',
    'Triagem',
    'https://www.thunderbird.net/',
  ],
  [
    'EML Parser',
    'Inspeção de estrutura e cabeçalhos EML',
    'Triagem',
    'https://eml-analyzer.herokuapp.com/',
  ],
  [
    'EML Viewer',
    'Visualização controlada de arquivo EML',
    'Triagem / Conteúdo',
    'https://eml-viewer.us/',
  ],
  [
    'Message Header Analyzer',
    'Leitura de cabeçalhos e autenticação declarada',
    'Triagem',
    'https://mha.azurewebsites.net/',
  ],
  [
    'PowerShell',
    'Operações locais e cálculo SHA-256',
    'Preservação',
    'https://learn.microsoft.com/powershell/',
  ],
  [
    'URLScan.io',
    'Consulta de capturas e relatórios históricos',
    'Enriquecimento / Conteúdo',
    'https://urlscan.io/',
  ],
  [
    'Google Public DNS',
    'Consulta pública de registros DNS',
    'Enriquecimento',
    'https://dns.google/',
  ],
  [
    'ARIN',
    'Consulta de registros de IP',
    'Enriquecimento',
    'https://www.arin.net/',
  ],
  [
    'Hurricane Electric BGP',
    'Consulta de prefixos e roteamento BGP',
    'Enriquecimento',
    'https://bgp.he.net/',
  ],
  [
    'RIPEstat',
    'Dados públicos de rede e ASN',
    'Enriquecimento / Correlação',
    'https://stat.ripe.net/',
  ],
  [
    'ctlogs.dev',
    'Pesquisa em Certificate Transparency',
    'Enriquecimento',
    'https://ctlogs.dev/',
  ],
  [
    'crt.sh',
    'Consulta de certificados digitais publicados',
    'Enriquecimento',
    'https://crt.sh/',
  ],
  [
    'PhishTank',
    'Consulta de classificações comunitárias',
    'Enriquecimento / Validação',
    'https://phishtank.org/',
  ],
  [
    'VirusTotal',
    'Consulta agregada de reputação',
    'Enriquecimento / Validação',
    'https://www.virustotal.com/',
  ],
  [
    'Wayback Machine',
    'Consulta de páginas históricas',
    'Conteúdo',
    'https://web.archive.org/',
  ],
  [
    'RDAP.org',
    'Consulta de registros de domínios',
    'Enriquecimento',
    'https://rdap.org/',
  ],
  [
    'Registro.br',
    'Dados de registro de domínios .br',
    'Enriquecimento',
    'https://registro.br/',
  ],
] as const

const glossary = [
  [
    'SHA-256',
    'Função hash que gera um resumo de 256 bits e permite comparar conteúdos.',
  ],
  [
    'MIME',
    'Padrão que descreve tipos e partes de mensagens, incluindo texto e anexos.',
  ],
  [
    'SPF',
    'Mecanismo DNS que declara servidores autorizados a enviar e-mail por um domínio.',
  ],
  [
    'DKIM',
    'Assinatura que permite verificar integridade e domínio de assinatura do e-mail.',
  ],
  [
    'DMARC',
    'Política que relaciona SPF/DKIM ao domínio visível no From.',
  ],
  [
    'DNS',
    'Sistema distribuído que associa nomes de domínio a endereços e serviços.',
  ],
  [
    'RDAP',
    'Protocolo para consultar dados de registro de domínios e recursos IP.',
  ],
  [
    'ASN',
    'Identificador de sistema autônomo participante do roteamento entre redes.',
  ],
  [
    'BGP',
    'Protocolo que troca informações de alcance de rotas entre sistemas autônomos.',
  ],
  [
    'TLS',
    'Protocolo que protege conexões e autentica nomes em certificados.',
  ],
  [
    'IOC',
    'Indicador de interesse investigativo, como domínio, IP, URL ou hash.',
  ],
  [
    'Cadeia de custódia',
    'Registro de posse, acesso, transferência e procedimentos aplicados à evidência.',
  ],
]

const toolUrl = Object.fromEntries(
  tools.map(([name, , , url]) => [name, url]),
) as Record<string, string>

const suggested: Record<string, string[]> = {
  domains: ['RDAP.org', 'Google Public DNS', 'Wayback Machine'],
  ipv4: ['ARIN', 'Hurricane Electric BGP', 'RIPEstat'],
  ipv6: ['ARIN', 'Hurricane Electric BGP', 'RIPEstat'],
  urls: ['URLScan.io', 'VirusTotal', 'PhishTank'],
  hashes: ['VirusTotal'],
  emails: ['Message Header Analyzer'],
}

function OwlMark() {
  return (
    <svg
      className="owl-mark"
      viewBox="0 0 48 48"
      role="img"
      aria-label="Red Owl"
    >
      <path
        d="M7 8 21 14 24 10 27 14 41 8 39 31 24 43 9 31Z"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.8"
        strokeLinejoin="round"
      />
      <path
        d="m8 8 3 12 10-6m19-6-3 12-10-6"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.8"
      />
      <circle
        cx="17"
        cy="25"
        r="5"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.6"
      />
      <circle
        cx="31"
        cy="25"
        r="5"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.6"
      />
      <path
        d="m22 32 2 3 2-3"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.4"
      />
    </svg>
  )
}

function bytes(n: number) {
  return n < 1024
    ? `${n} B`
    : n < 1048576
      ? `${(n / 1024).toFixed(1)} KB`
      : `${(n / 1048576).toFixed(2)} MB`
}

function utc(v: string) {
  try {
    return (
      new Intl.DateTimeFormat('pt-BR', {
        dateStyle: 'medium',
        timeStyle: 'medium',
        timeZone: 'UTC',
      }).format(new Date(v)) + ' UTC'
    )
  } catch {
    return v
  }
}

function dl(name: string, body: string, type: string) {
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([body], { type }))
  a.download = name
  a.click()
  URL.revokeObjectURL(a.href)
}

function apiErrorMessage(detail: unknown, fallback: string) {
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => {
        if (typeof item === 'string') return item
        if (item && typeof item === 'object') {
          const message = 'msg' in item ? item.msg : 'message' in item ? item.message : null
          return typeof message === 'string' ? message : null
        }
        return null
      })
      .filter((message): message is string => Boolean(message))
    if (messages.length) return messages.join(' · ')
  }
  if (detail && typeof detail === 'object') {
    if ('msg' in detail && typeof detail.msg === 'string') return detail.msg
    if ('message' in detail && typeof detail.message === 'string') return detail.message
  }
  return fallback
}

function esc(v: unknown) {
  return String(v ?? '').replace(
    /[&<>"']/g,
    (c) =>
      ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;',
      })[c]!,
  )
}

function htmlReport(r: AnalysisResult) {
  const blocks = Object.entries(r.indicators)
    .map(
      ([k, items]) =>
        `<h3>${esc(labels[k] || k)}</h3><ul>${
          items
            .map(
              (x) =>
                `<li><code>${esc(x.value)}</code> — ${esc(x.source)} (${esc(x.classification)})</li>`,
            )
            .join('') || '<li>Nenhum indicador identificado.</li>'
        }</ul>`,
    )
    .join('')

  return `<!doctype html><html lang="pt-BR"><meta charset="utf-8"><title>Red Owl — Relatório</title><style>body{font:16px/1.5 Arial;max-width:950px;margin:40px auto;padding:0 20px;color:#18212b}h1,h2{color:#821f2a}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:8px;text-align:left}code{overflow-wrap:anywhere}</style><h1>Red Owl — Relatório de análise</h1><p>Análise automatizada local; interpretação e validação humanas são necessárias.</p><h2>Identificação e preservação</h2><table><tr><th>Arquivo</th><td>${esc(r.evidence.filename)}</td></tr><tr><th>Formato</th><td>${esc(r.evidence.format)}</td></tr><tr><th>Tamanho</th><td>${bytes(r.evidence.size_bytes)}</td></tr><tr><th>SHA-256</th><td><code>${esc(r.evidence.sha256)}</code></td></tr><tr><th>Processado</th><td>${esc(r.evidence.processed_at_utc)}</td></tr></table><h2>Resultados</h2>${blocks}<h2>Linha do tempo</h2><ul>${r.timeline
    .map(
      (x) =>
        `<li>${esc(x.utc || x.original)} — ${esc(x.event)} — ${esc(x.source)} (${esc(x.classification)})</li>`,
    )
    .join('')}</ul><h2>Correlações</h2><ul>${r.correlations
    .map(
      (x) =>
        `<li>${esc(x.justification)} Fontes: ${esc(x.sources.join(', '))}</li>`,
    )
    .join('')}</ul><h2>Alertas</h2><ul>${r.alerts
    .map(
      (x) =>
        `<li><b>${esc(x.title)}:</b> ${esc(x.detail)}</li>`,
    )
    .join('')}</ul><h2>Limitações</h2><ul>${r.limitations
    .map((x) => `<li>${esc(x)}</li>`)
    .join('')}</ul></html>`
}

function App() {
  const [page, setPage] = useState<Page>('dashboard')
  const [result, setResult] = useState<AnalysisResult | null>(null)
  const [stage, setStage] = useState(0)
  const [activeCaseId, setActiveCaseId] = useState<string | null>(null)
  const [cases, setCases] = useState<SavedCase[]>([])
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null)
  const [googleConfig, setGoogleConfig] = useState<GoogleConfig>({ google_enabled: false, google_client_id: '', hosted_demo: false })
  const [authLoading, setAuthLoading] = useState(true)
  const [authError, setAuthError] = useState('')
  const [recoveryCode, setRecoveryCode] = useState<string | null>(null)
  const [savingCase, setSavingCase] = useState(false)
  const [confirmNewAnalysis, setConfirmNewAnalysis] = useState(false)
  const [aboutOpen, setAboutOpen] = useState(false)
  const [deleteAccountOpen, setDeleteAccountOpen] = useState(false)
  const [accountDeleteNotice, setAccountDeleteNotice] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [dragging, setDragging] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [search, setSearch] = useState('')
  const [openGlossary, setOpenGlossary] = useState<string | null>(null)

  const input = useRef<HTMLInputElement>(null)

  const refreshCases = async () => {
    const response = await fetch('/api/cases')
    if (!response.ok) throw new Error('Não foi possível carregar os casos salvos.')
    setCases(await response.json())
  }

  useEffect(() => {
    fetch('/api/auth/config').then((response) => response.json()).then(setGoogleConfig).catch(() => undefined)
    fetch('/api/auth/status')
      .then(async (response) => {
        if (!response.ok) throw new Error('Não foi possível conectar à API local.')
        const status: AuthStatus = await response.json()
        setAuthStatus(status)
        if (status.authenticated) await refreshCases()
      })
      .catch((error) => setAuthError(error.message))
      .finally(() => setAuthLoading(false))
  }, [])

  const handleAuthenticated = async () => {
    setAuthError('')
    setAccountDeleteNotice('')
    try {
      const response = await fetch('/api/auth/status')
      if (!response.ok) throw new Error('Não foi possível verificar a sessão local.')
      setAuthStatus(await response.json())
      await refreshCases()
    } catch (error) {
      setAuthError(error instanceof Error ? error.message : 'Falha ao carregar casos.')
    }
  }

  const googleAuth = async (credential: string, mode: 'login' | 'register') => {
    const response = await fetch(`/api/auth/google/${mode}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(mode === 'register' ? { credential, terms_accepted: true } : { credential }),
    })
    const data = await response.json()
    if (!response.ok) throw new Error(apiErrorMessage(data.detail, mode === 'login' ? 'Não foi possível entrar com Google.' : 'Não foi possível criar a conta Google.'))
    await handleAuthenticated()
  }

  const googleLink = async (credential: string) => {
    const response = await fetch('/api/auth/google/link', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ credential }),
    })
    const data = await response.json()
    if (!response.ok) throw new Error(apiErrorMessage(data.detail, 'Não foi possível vincular a conta Google.'))
    await handleAuthenticated()
  }

  const createRecoveryCode = async () => {
    const response = await fetch('/api/auth/recovery-code', { method: 'POST' })
    const data = await response.json()
    if (!response.ok) throw new Error(apiErrorMessage(data.detail, 'Não foi possível criar o código.'))
    setRecoveryCode(data.recovery_code)
    setAuthStatus((current) => current ? { ...current, recovery_configured: true } : current)
  }

  const logout = async () => {
    await fetch('/api/auth/logout', { method: 'POST' })
    setAuthStatus({ configured: true, authenticated: false, recovery_configured: false, google_linked: false })
    setCases([])
    setResult(null)
    setActiveCaseId(null)
    setStage(0)
    setFile(null)
    setError('')
    setPage('dashboard')
  }

  const deleteAccount = async () => {
    const response = await fetch('/api/auth/account', {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirmation: 'EXCLUIR' }),
    })
    const data = await response.json()
    if (!response.ok) throw new Error(apiErrorMessage(data.detail, 'Não foi possível excluir a conta.'))

    setDeleteAccountOpen(false)
    setAuthError('')
    setAuthStatus({ configured: false, authenticated: false, recovery_configured: false, google_linked: false })
    setAccountDeleteNotice('Sua conta Red Owl e os casos salvos foram excluídos.')
    setCases([])
    setResult(null)
    setActiveCaseId(null)
    setStage(0)
    setFile(null)
    setError('')
    setPage('dashboard')
  }

  const saveCase = async () => {
    if (!result) return
    setSavingCase(true)
    setError('')
    try {
      const response = await fetch(activeCaseId ? `/api/cases/${encodeURIComponent(activeCaseId)}` : '/api/cases', {
        method: activeCaseId ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ result, current_stage: stage }),
      })
      const data = await response.json()
      if (!response.ok) throw new Error(apiErrorMessage(data.detail, 'Não foi possível salvar o caso.'))
      setActiveCaseId(data.id)
      setStage(data.current_stage)
      await refreshCases()
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Falha ao salvar o caso.')
    } finally {
      setSavingCase(false)
    }
  }

  const openCase = async (caseId: string) => {
    const response = await fetch(`/api/cases/${encodeURIComponent(caseId)}`)
    const data = await response.json()
    if (!response.ok) throw new Error(apiErrorMessage(data.detail, 'Não foi possível abrir o caso.'))
    setResult(data.result)
    setStage(data.current_stage)
    setActiveCaseId(data.id)
    setPage('results')
  }

  const removeCase = async (caseId: string) => {
    if (!window.confirm('Remover este caso salvo do Red Owl?')) return
    const response = await fetch(`/api/cases/${encodeURIComponent(caseId)}`, { method: 'DELETE' })
    if (!response.ok) throw new Error('Não foi possível excluir o caso.')
    setCases((current) => current.filter((item) => item.id !== caseId))
    if (activeCaseId === caseId) setActiveCaseId(null)
  }

  const selectStage = async (nextStage: number) => {
    setStage(nextStage)
    if (!activeCaseId) return
    const response = await fetch(`/api/cases/${encodeURIComponent(activeCaseId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_stage: nextStage }),
    })
    if (!response.ok) setError('A etapa mudou na tela, mas não foi salva no caso.')
    else refreshCases().catch(() => undefined)
  }

  const changeSavedStage = async (caseId: string, nextStage: number) => {
    const response = await fetch(`/api/cases/${encodeURIComponent(caseId)}`, {
      method: 'PATCH', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_stage: nextStage }),
    })
    const data = await response.json()
    if (!response.ok) throw new Error(apiErrorMessage(data.detail, 'Não foi possível atualizar a etapa.'))
    setCases((current) => current.map((item) => item.id === caseId ? { ...item, current_stage: nextStage } : item))
    if (activeCaseId === caseId) setStage(nextStage)
  }

  const choose = (f: File | null) => {
    setError('')

    if (!f) {
      setFile(null)
      return
    }

    const ext = f.name.split('.').pop()?.toLowerCase()

    if (!['eml', 'json'].includes(ext || '')) {
      setFile(null)
      setError('Formato não permitido. Selecione .eml ou .json.')
      return
    }

    if (f.size > 10 * 1024 * 1024) {
      setFile(null)
      setError('O arquivo ultrapassa o limite de 10 MB.')
      return
    }

    setFile(f)
  }

  const analyze = async () => {
    if (!file) return

    setLoading(true)
    setError('')

    try {
      const form = new FormData()
      form.append('file', file)

      const res = await fetch('/api/analyze', {
        method: 'POST',
        body: form,
      })
      const data = await res.json()

      if (!res.ok) {
        throw Error(
          apiErrorMessage(data.detail, 'Não foi possível analisar o arquivo.'),
        )
      }

      setResult(data)
      setPage('results')
    } catch (e) {
      setError(
        e instanceof Error
          ? e.message
          : 'Falha de comunicação com a API local.',
      )
    } finally {
      setLoading(false)
    }
  }

  const filtered = useMemo(
    () =>
      tools.filter((t) =>
        t
          .join(' ')
          .toLocaleLowerCase('pt-BR')
          .includes(search.toLocaleLowerCase('pt-BR')),
      ),
    [search],
  )

  const navIcon: Record<Page, any> = {
    dashboard: Activity,
    cases: FolderOpen,
    analyze: Upload,
    results: FileText,
    guide: BookOpen,
    library: Boxes,
  }

  const go = (p: Page) => {
    setError('')
    if (p === 'analyze') {
      setConfirmNewAnalysis(true)
      return
    }
    if (p === 'results' && !result) {
      setPage('analyze')
      return
    }

    setPage(p)
  }

  const startNewAnalysis = () => {
    choose(null)
    setResult(null)
    setActiveCaseId(null)
    setStage(0)
    setConfirmNewAnalysis(false)
    setPage('analyze')
  }

  if (authLoading) {
    return <AuthScreen loading onAuthenticated={handleAuthenticated} error={authError} googleConfig={googleConfig} onGoogleAuth={googleAuth} />
  }

  if (!authStatus?.authenticated) {
    return (
      <AuthScreen
        onAuthenticated={handleAuthenticated}
        error={authError}
        notice={accountDeleteNotice}
        googleConfig={googleConfig}
        onGoogleAuth={googleAuth}
      />
    )
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <OwlMark />
          </div>
          <div>
            <strong>RED OWL</strong>
            <span>Automated Cyber Investigation</span>
          </div>
        </div>

        <div className="side-label">WORKSPACE</div>

        <nav>
          {nav.map((n) => {
            const I = navIcon[n.id]

            return (
              <button
                className={`nav-item ${page === n.id ? 'active' : ''}`}
                key={n.id}
                onClick={() => go(n.id)}
              >
                <I size={18} />
                <span>
                  {n.label}
                  <small>{n.hint}</small>
                </span>
                {page === n.id && <i />}
              </button>
            )
          })}
        </nav>

        <div className="sidebar-bottom">
          <button className="about-trigger" onClick={() => setAboutOpen(true)} aria-haspopup="dialog">
            <Info size={17} />
            <span><b>Sobre</b><small>Red Owl · v0.1.0</small></span>
            <ChevronRight size={15} />
          </button>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb">
            Red Owl <ChevronRight size={14} />
            <span>{nav.find((n) => n.id === page)?.label}</span>
          </div>
          <div className="topbar-right">
            <button className="logout-button delete-account-button" onClick={() => setDeleteAccountOpen(true)} title="Excluir conta" aria-label="Excluir conta">
              <Trash2 size={15} /> <span>Excluir conta</span>
            </button>
            <button className="logout-button" onClick={logout} title="Sair">
              <LogOut size={15} /> Sair
            </button>
          </div>
        </header>

        <div className="page-wrap">
          {googleConfig.hosted_demo && <div className="hosted-demo-warning">Ambiente de demonstração hospedado: arquivos enviados são processados no servidor e casos salvos ficam no banco remoto. Use somente dados fictícios ou sanitizados.</div>}
          {error && (page === 'guide' || page === 'dashboard') && (
            <div className="error-banner">
              <AlertTriangle size={17} /> {error}
            </div>
          )}
          {page === 'dashboard' && (
            <Dashboard
              result={result}
              savedCount={cases.length}
              recoveryConfigured={authStatus.recovery_configured || authStatus.google_linked}
              onCreateRecovery={() => createRecoveryCode().catch((error) => setError(error.message))}
              googleLinked={authStatus.google_linked}
              googleConfig={googleConfig}
              onGoogleLink={googleLink}
              goAnalyze={() => go('analyze')}
              goCases={() => go('cases')}
              goGuide={() => go('guide')}
              goLibrary={() => go('library')}
            />
          )}

          {page === 'cases' && (
            <SavedCases
              cases={cases}
              hostedDemo={googleConfig.hosted_demo}
              onOpen={(caseId) => openCase(caseId).catch((error) => setError(error.message))}
              onDelete={(caseId) => removeCase(caseId).catch((error) => setError(error.message))}
              onStageChange={(caseId, nextStage) => changeSavedStage(caseId, nextStage).catch((error) => setError(error.message))}
              onNew={() => go('analyze')}
              error={error}
            />
          )}

          {page === 'analyze' && (
            <section className="page">
              <Heading
                eyebrow={googleConfig.hosted_demo ? 'DEMONSTRAÇÃO HOSPEDADA' : 'TRIAGEM LOCAL'}
                title="Nova análise"
                subtitle={googleConfig.hosted_demo
                  ? 'Envie somente arquivos fictícios ou sanitizados. O processamento ocorre no servidor, sem abrir links nem executar anexos.'
                  : 'Envie um EML ou JSON. O conteúdo será processado localmente, sem abrir links nem executar anexos.'}
              />

              <div className="analysis-layout">
                <div
                  className={`dropzone ${dragging ? 'dragging' : ''} ${file ? 'has-file' : ''}`}
                  onDragOver={(e) => {
                    e.preventDefault()
                    setDragging(true)
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={(e) => {
                    e.preventDefault()
                    setDragging(false)
                    choose(e.dataTransfer.files[0] || null)
                  }}
                  onClick={() => input.current?.click()}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) =>
                    e.key === 'Enter' && input.current?.click()
                  }
                >
                  <input
                    ref={input}
                    hidden
                    type="file"
                    accept=".eml,.json"
                    onChange={(e: ChangeEvent<HTMLInputElement>) =>
                      choose(e.target.files?.[0] || null)
                    }
                  />

                  {file ? (
                    <>
                      <div className="upload-icon selected">
                        {file.name.toLowerCase().endsWith('.json') ? (
                          <FileJson2 />
                        ) : (
                          <Mail />
                        )}
                      </div>
                      <b>{file.name}</b>
                      <span>
                        {bytes(file.size)} ·{' '}
                        {file.name.split('.').pop()?.toUpperCase()}
                      </span>
                      <button
                        className="inline-button"
                        onClick={(e) => {
                          e.stopPropagation()
                          choose(null)
                        }}
                      >
                        <X size={14} /> Remover
                      </button>
                    </>
                  ) : (
                    <>
                      <div className="upload-icon">
                        <Upload size={24} />
                      </div>
                      <b>Arraste o arquivo até aqui</b>
                      <span>ou escolha no computador</span>
                      <button className="button secondary" type="button">
                        Selecionar arquivo
                      </button>
                      <small>Somente .eml ou .json · até 10 MB</small>
                    </>
                  )}
                </div>

                <aside className="analysis-side">
                  <div className="panel">
                    <h3>
                      <ShieldCheck size={17} /> O que acontece
                    </h3>
                    <ul className="check-list">
                      <li>
                        <Check /> Validação de formato e tamanho
                      </li>
                      <li>
                        <Check /> Cálculo de hash SHA-256
                      </li>
                      <li>
                        <Check /> Extração local com procedência
                      </li>
                      <li>
                        <Check /> Nenhuma consulta externa automática
                      </li>
                      <li>
                        <Check /> Upload temporário fechado ao final
                      </li>
                    </ul>
                  </div>

                  <div className="notice">
                    <Info size={16} />
                    <span>
                      Links são identificados sem acesso. Anexos não são abertos
                      nem executados.
                    </span>
                  </div>
                </aside>
              </div>

              {error && (
                <div className="error-banner">
                  <AlertTriangle size={18} />
                  {error}
                </div>
              )}

              <div className="form-actions">
                <span>
                  <LockKeyhole size={14} /> Upload temporário encerrado ao fim da
                  requisição.
                </span>
                <button
                  className="button primary"
                  disabled={!file || loading}
                  onClick={analyze}
                >
                  {loading ? (
                    <>
                      <i className="spinner" /> Analisando…
                    </>
                  ) : (
                    <>
                      Iniciar análise <ArrowRight size={16} />
                    </>
                  )}
                </button>
              </div>
            </section>
          )}

          {page === 'results' && result && (
            <Results
              result={result}
              hostedDemo={googleConfig.hosted_demo}
              onJson={() =>
                dl(
                  'red-owl-resultados.json',
                  JSON.stringify(result, null, 2),
                  'application/json',
                )
              }
              onHtml={() =>
                dl(
                  'red-owl-relatorio.html',
                  htmlReport(result),
                  'text/html;charset=utf-8',
                )
              }
              onNew={() => go('analyze')}
              onSave={saveCase}
              saving={savingCase}
              saved={Boolean(activeCaseId)}
              error={error}
            />
          )}

          {page === 'results' && !result && (
            <Empty
              title="Nenhuma análise nesta sessão"
              body="Envie um arquivo para gerar resultados temporários."
              action="Nova análise"
              onClick={() => go('analyze')}
            />
          )}

          {page === 'guide' && (
            <Guide selected={stage} onSelect={selectStage} />
          )}

          {page === 'library' && (
            <Library
              search={search}
              setSearch={setSearch}
              tools={filtered}
              open={openGlossary}
              setOpen={setOpenGlossary}
            />
          )}
        </div>

        <footer className="page-footer">
          <span>Red Owl · apoio acadêmico à triagem</span>
          <span>
            <Shield size={13} /> Interpretação humana necessária
          </span>
          <a href="/termos-de-uso.html" target="_blank" rel="noopener noreferrer">Termos de Uso</a>
        </footer>
      </main>
      {recoveryCode && (
        <RecoveryCodeModal
          code={recoveryCode}
          onDone={() => setRecoveryCode(null)}
        />
      )}
      {confirmNewAnalysis && (
        <ConfirmNewAnalysisModal
          onCancel={() => setConfirmNewAnalysis(false)}
          onConfirm={startNewAnalysis}
        />
      )}
      {deleteAccountOpen && (
        <DeleteAccountModal
          onCancel={() => setDeleteAccountOpen(false)}
          onConfirm={deleteAccount}
        />
      )}
      {aboutOpen && <AboutModal onClose={() => setAboutOpen(false)} />}
    </div>
  )
}

function AboutModal({ onClose }: { onClose: () => void }) {
  return (
    <div className="recovery-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="about-title" onClick={onClose}>
      <section className="recovery-modal about-modal" onClick={(event) => event.stopPropagation()}>
        <button className="about-close" onClick={onClose} aria-label="Fechar">
          <X size={17} />
        </button>
        <div className="eyebrow">PROJETO ACADÊMICO · TCC</div>
        <h2 id="about-title">Sobre o Red Owl</h2>
        <p>Ferramenta de apoio à triagem de arquivos EML e JSON e à organização de etapas investigativas OSINT. Os resultados exigem revisão e interpretação humana.</p>
        <dl className="about-details">
          <div><dt>Versão</dt><dd>0.1.0</dd></div>
          <div><dt>Tecnologias</dt><dd>React · Python · FastAPI · PostgreSQL</dd></div>
          <div><dt>Responsável</dt><dd>Vinícius Betti</dd></div>
          <div><dt>Contato</dt><dd><a href="mailto:viniciusbettips@gmail.com">viniciusbettips@gmail.com</a></dd></div>
        </dl>
        <a className="about-terms" href="/termos-de-uso.html" target="_blank" rel="noopener noreferrer">Ler os Termos de Uso <ExternalLink size={13} /></a>
        <button className="button secondary" onClick={onClose}>Fechar</button>
      </section>
    </div>
  )
}

function AuthScreen({
  loading = false,
  error,
  notice = '',
  onAuthenticated,
  googleConfig,
  onGoogleAuth,
}: {
  loading?: boolean
  error: string
  notice?: string
  onAuthenticated: () => Promise<void>
  googleConfig: GoogleConfig
  onGoogleAuth: (credential: string, mode: 'login' | 'register') => Promise<void>
}) {
  const [mode, setMode] = useState<'login' | 'register'>('login')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [setupCode, setSetupCode] = useState('')
  const [recoveryCodeInput, setRecoveryCodeInput] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [recovering, setRecovering] = useState(false)
  const [codeConfirmed, setCodeConfirmed] = useState(false)
  const [formError, setFormError] = useState('')
  const [formNotice, setFormNotice] = useState('')
  const [googleError, setGoogleError] = useState('')
  const [googleBusy, setGoogleBusy] = useState(false)
  const [termsAccepted, setTermsAccepted] = useState(false)

  const handleGoogleCredential = async (credential: string) => {
    if (mode === 'register' && !termsAccepted) {
      setGoogleError('Leia e aceite os Termos de Uso para criar sua conta.')
      return
    }
    setGoogleBusy(true)
    setGoogleError('')
    try {
      await onGoogleAuth(credential, mode)
    } catch (error) {
      setGoogleError(error instanceof Error ? error.message : 'Falha ao entrar com Google.')
    } finally {
      setGoogleBusy(false)
    }
  }

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (!recovering && mode === 'register' && !termsAccepted) {
      setFormError('Leia e aceite os Termos de Uso para criar sua conta.')
      return
    }
    setBusy(true)
    setFormError('')
    setFormNotice('')
    try {
      if (recovering) {
        const response = await fetch('/api/auth/recover', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, recovery_code: recoveryCodeInput, new_password: newPassword }),
        })
        const data = await response.json()
        if (!response.ok) throw new Error(apiErrorMessage(data.detail, 'Não foi possível redefinir a senha.'))
        setRecovering(false)
        setPassword('')
        setRecoveryCodeInput('')
        setNewPassword('')
        setFormNotice('Senha redefinida. Entre com a nova senha; o código usado foi invalidado.')
        return
      }

      const response = await fetch(mode === 'login' ? '/api/auth/login' : '/api/auth/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(mode === 'register' ? { username, password, terms_accepted: termsAccepted } : { username, password }),
      })
      const data = await response.json()
      if (!response.ok) throw new Error(apiErrorMessage(data.detail, 'Não foi possível entrar.'))
      if (data.recovery_code) {
        setSetupCode(data.recovery_code)
        return
      }
      await onAuthenticated()
    } catch (submitError) {
      setFormError(
        submitError instanceof Error
          ? submitError.message
          : 'Falha de comunicação com a API local.',
      )
    } finally {
      setBusy(false)
    }
  }

  const copyRecoveryCode = async () => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable')
      await navigator.clipboard.writeText(setupCode)
      setCodeConfirmed(true)
    } catch {
      setFormError('Não foi possível copiar. Anote o código em um local seguro.')
    }
  }

  return (
    <main className="auth-shell">
      <div className="auth-card">
        <div className="auth-brand">
          <div className="brand-icon"><OwlMark /></div>
          <div><strong>RED OWL</strong><span>Automated Cyber Investigation</span></div>
        </div>
        <div className="eyebrow">{googleConfig.hosted_demo ? 'ACESSO À DEMONSTRAÇÃO' : 'ACESSO LOCAL'}</div>
        {googleConfig.hosted_demo && <div className="hosted-demo-warning">Ambiente hospedado de demonstração: os casos salvos ficam em banco de dados na nuvem. Não use evidências reais ou identificáveis.</div>}
        <h1>
          {loading ? 'Iniciando…' : setupCode ? 'Guarde seu código' : recovering ? 'Recuperar senha' : mode === 'login' ? 'Entrar' : 'Criar conta'}
        </h1>
        <p className="auth-description">
          {loading
            ? (googleConfig.hosted_demo ? 'Conectando ao serviço hospedado.' : 'Conectando à API local.')
            : setupCode
              ? 'Este código é exibido uma única vez. Guarde-o fora deste computador, por exemplo em um gerenciador de senhas. Se perdê-lo depois, entre e gere outro.'
              : recovering
                ? 'Use o código de recuperação atual. Ele só pode ser usado uma vez; depois do login, gere outro para manter a recuperação ativa.'
                : mode === 'login'
                  ? 'Entre com sua conta Google ou com seu usuário e senha do Red Owl.'
                  : 'Crie uma conta com Google ou cadastre usuário e senha. Cada conta mantém seus próprios casos.'}
        </p>

        {!loading && !setupCode && !recovering && (
          <div className="auth-mode-switch" role="tablist" aria-label="Acesso à conta">
            <button type="button" role="tab" aria-selected={mode === 'login'} className={mode === 'login' ? 'active' : ''} onClick={() => { setMode('login'); setFormError(''); setGoogleError(''); setTermsAccepted(false) }}>Entrar</button>
            <button type="button" role="tab" aria-selected={mode === 'register'} className={mode === 'register' ? 'active' : ''} onClick={() => { setMode('register'); setFormError(''); setGoogleError(''); setTermsAccepted(false) }}>Criar conta</button>
          </div>
        )}

        {!loading && !setupCode && !recovering && mode === 'register' && (
          <label className="terms-acceptance">
            <input type="checkbox" checked={termsAccepted} onChange={(event) => setTermsAccepted(event.target.checked)} />
            <span>Li e aceito os <a href="/termos-de-uso.html" target="_blank" rel="noopener noreferrer">Termos de Uso</a>.</span>
          </label>
        )}

        {!loading && !setupCode && !recovering && (
          <div className="google-login-block">
            {googleConfig.google_enabled ? (
              <>
                <GoogleSignInButton clientId={googleConfig.google_client_id} text={mode === 'login' ? 'signin_with' : 'signup_with'} onCredential={handleGoogleCredential} />
                {googleBusy && <small>Validando acesso…</small>}
                {googleError && <div className="error-banner"><AlertTriangle size={16} />{googleError}</div>}
                <div className="auth-divider"><span>ou use {mode === 'login' ? 'usuário e senha do Red Owl' : 'cadastre usuário e senha'}</span></div>
              </>
            ) : (
              <div className="google-config-note">Configure o Client ID do Google no arquivo <code>.env</code> para ativar o login com Google.</div>
            )}
          </div>
        )}

        {!loading && setupCode ? (
          <div className="recovery-code-panel">
            <code>{setupCode}</code>
            <button className="button secondary" onClick={copyRecoveryCode}>
              <ClipboardCheck size={15} /> Copiar código
            </button>
            <label className="recovery-confirm">
              <input type="checkbox" checked={codeConfirmed} onChange={(event) => setCodeConfirmed(event.target.checked)} />
              Guardei o código em um local seguro, separado do computador.
            </label>
            {formError && <div className="error-banner"><AlertTriangle size={17} />{formError}</div>}
            <button
              className="button primary"
              disabled={!codeConfirmed || busy}
              onClick={() => onAuthenticated().catch((err) => setFormError(err.message))}
            >
              Continuar para o Red Owl <ArrowRight size={16} />
            </button>
          </div>
        ) : !loading ? (
          <form className="auth-form" onSubmit={submit}>
              <label>
              Usuário
              <input autoComplete="username" required minLength={3} maxLength={48} value={username} onChange={(event) => setUsername(event.target.value)} />
            </label>
            {recovering ? (
              <>
                <label>
                  Código de recuperação <span>32 caracteres hexadecimais</span>
                  <input autoComplete="off" required minLength={32} maxLength={32} value={recoveryCodeInput} onChange={(event) => setRecoveryCodeInput(event.target.value.trim())} />
                </label>
                <label>
                  Nova senha <span>Mínimo de 12 caracteres</span>
                  <input type="password" autoComplete="new-password" required minLength={12} maxLength={128} value={newPassword} onChange={(event) => setNewPassword(event.target.value)} />
                </label>
              </>
            ) : (
              <label>
                Senha <span>{mode === 'login' ? 'Digite sua senha' : 'Mínimo de 12 caracteres'}</span>
                <input type="password" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} required minLength={12} maxLength={128} value={password} onChange={(event) => setPassword(event.target.value)} />
              </label>
            )}
            {(formError || error) && <div className="error-banner"><AlertTriangle size={17} /> {formError || error}</div>}
            {notice && <div className="success-banner"><Check size={16} /> {notice}</div>}
            {formNotice && <div className="success-banner"><Check size={16} /> {formNotice}</div>}
            <button className="button primary" disabled={busy || Boolean(error)}>
              <LockKeyhole size={16} />
              {busy ? 'Aguarde…' : recovering ? 'Redefinir senha' : mode === 'login' ? 'Entrar' : 'Criar conta'}
            </button>
            {mode === 'login' && (
              <button
                className="text-button auth-toggle"
                type="button"
                onClick={() => { setRecovering(!recovering); setFormError(''); setFormNotice('') }}
              >
                {recovering ? 'Voltar ao login' : 'Esqueci minha senha'}
              </button>
            )}
          </form>
        ) : null}

        {!googleConfig.hosted_demo && (
          <div className="auth-local-note">
            <ShieldCheck size={17} />
            <p>
              Os casos ficam em <code>%LOCALAPPDATA%\RedOwl</code> e não são enviados
              a serviços externos. O banco local não é criptografado pela senha do
              aplicativo: habilite a criptografia do dispositivo e proteja cópias
              de segurança.
            </p>
          </div>
        )}
      </div>
    </main>
  )
}

function ConfirmNewAnalysisModal({
  onCancel,
  onConfirm,
}: {
  onCancel: () => void
  onConfirm: () => void
}) {
  return (
    <div className="recovery-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="new-analysis-title">
      <section className="recovery-modal confirm-modal">
        <div className="eyebrow">NOVA ANÁLISE</div>
        <h2 id="new-analysis-title">Tem certeza que deseja fazer uma nova análise e fechar o caso?</h2>
        <p>O caso salvo continuará disponível na lista de casos. A análise aberta nesta sessão será fechada.</p>
        <div className="confirm-actions">
          <button className="button secondary" onClick={onCancel}>Cancelar</button>
          <button className="button primary" onClick={onConfirm}>Sim, iniciar nova análise</button>
        </div>
      </section>
    </div>
  )
}

function DeleteAccountModal({
  onCancel,
  onConfirm,
}: {
  onCancel: () => void
  onConfirm: () => Promise<void>
}) {
  const [confirmation, setConfirmation] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const submit = async () => {
    setBusy(true)
    setError('')
    try {
      await onConfirm()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Não foi possível excluir a conta.')
      setBusy(false)
    }
  }

  return (
    <div className="recovery-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="delete-account-title">
      <section className="recovery-modal confirm-modal">
        <div className="eyebrow">EXCLUSÃO DE CONTA</div>
        <h2 id="delete-account-title">Excluir sua conta Red Owl?</h2>
        <p>Esta ação exclui sua conta, os casos salvos e as sessões abertas. Não pode ser desfeita. Sua conta Google permanece intacta.</p>
        <label className="delete-confirm-label" htmlFor="delete-account-confirmation">Digite EXCLUIR para confirmar</label>
        <input
          id="delete-account-confirmation"
          className="delete-confirm-input"
          autoComplete="off"
          value={confirmation}
          onChange={(event) => setConfirmation(event.target.value)}
        />
        {error && <div className="error-banner"><AlertTriangle size={16} />{error}</div>}
        <div className="confirm-actions">
          <button className="button secondary" onClick={onCancel} disabled={busy}>Cancelar</button>
          <button className="button danger-button" onClick={submit} disabled={busy || confirmation !== 'EXCLUIR'}>
            <Trash2 size={15} /> {busy ? 'Excluindo…' : 'Excluir conta e casos'}
          </button>
        </div>
      </section>
    </div>
  )
}

function GoogleSignInButton({
  clientId,
  text,
  onCredential,
}: {
  clientId: string
  text: 'signin_with' | 'signup_with'
  onCredential: (credential: string) => void
}) {
  const container = useRef<HTMLDivElement>(null)
  const callback = useRef(onCredential)

  useEffect(() => { callback.current = onCredential }, [onCredential])

  useEffect(() => {
    let active = true
    const render = () => {
      const google = (window as any).google
      if (!active || !google?.accounts?.id || !container.current) return
      container.current.replaceChildren()
      google.accounts.id.initialize({
        client_id: clientId,
        callback: (response: { credential?: string }) => {
          if (response.credential) callback.current(response.credential)
        },
      })
      google.accounts.id.renderButton(container.current, {
        theme: 'outline', size: 'large', text, shape: 'rectangular',
        width: Math.min(360, container.current.clientWidth || 360),
      })
    }
    const existing = document.getElementById('google-identity-services') as HTMLScriptElement | null
    if ((window as any).google?.accounts?.id) render()
    else if (existing) existing.addEventListener('load', render, { once: true })
    else {
      const script = document.createElement('script')
      script.id = 'google-identity-services'
      script.src = 'https://accounts.google.com/gsi/client'
      script.async = true
      script.defer = true
      script.addEventListener('load', render, { once: true })
      document.head.appendChild(script)
    }
    return () => { active = false }
  }, [clientId, text])

  return <div className="google-button-slot" ref={container} />
}

function RecoveryCodeModal({
  code,
  onDone,
}: {
  code: string
  onDone: () => void
}) {
  const [copied, setCopied] = useState(false)
  const [confirmed, setConfirmed] = useState(false)
  const [error, setError] = useState('')

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code)
      setCopied(true)
    } catch {
      setError('A cópia automática falhou. Selecione e copie o código manualmente.')
    }
  }

  return (
    <div className="recovery-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="recovery-modal-title">
      <section className="recovery-modal">
        <div className="eyebrow">CÓDIGO DE USO ÚNICO</div>
        <h2 id="recovery-modal-title">Guarde seu código de recuperação</h2>
        <p>Ele não poderá ser exibido novamente. Guarde-o fora deste computador; não o deixe junto aos casos salvos. Qualquer código anterior foi invalidado.</p>
        <code className="recovery-code-value">{code}</code>
        <button className="button secondary" onClick={copy}>
          <ClipboardCheck size={15} /> {copied ? 'Código copiado' : 'Copiar código'}
        </button>
        {error && <div className="error-banner"><AlertTriangle size={16} />{error}</div>}
        <label className="recovery-confirm">
          <input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />
          Salvei o código em um local seguro e separado.
        </label>
        <button className="button primary" disabled={!confirmed} onClick={onDone}>
          Continuar <ArrowRight size={16} />
        </button>
      </section>
    </div>
  )
}

function SavedCases({
  cases,
  hostedDemo,
  onOpen,
  onDelete,
  onStageChange,
  onNew,
  error,
}: {
  cases: SavedCase[]
  hostedDemo: boolean
  onOpen: (id: string) => void
  onDelete: (id: string) => void
  onStageChange: (id: string, stage: number) => void
  onNew: () => void
  error: string
}) {
  return (
    <section className="page">
      <Heading
        eyebrow={hostedDemo ? 'ARMAZENAMENTO HOSPEDADO' : 'ARMAZENAMENTO LOCAL'}
        title="Casos salvos"
        subtitle={hostedDemo
          ? 'Análises e etapas ficam no PostgreSQL remoto. Os arquivos originais não são mantidos como casos.'
          : 'Análises e etapa atual ficam no banco local deste computador. Os arquivos EML/JSON originais não são armazenados.'}
      />
      {error && <div className="error-banner"><AlertTriangle size={17} />{error}</div>}
      {cases.length ? (
        <div className="saved-cases-grid">
          {cases.map((item) => (
            <article className="saved-case-card" key={item.id}>
              <div className="saved-case-icon"><FileText size={19} /></div>
              <div className="saved-case-info">
                <h2>{item.filename}</h2>
                <p>{item.format.toUpperCase()} · {bytes(item.size_bytes)}</p>
                <label className="saved-stage-control">Etapa atual
                  <select value={item.current_stage} onChange={(event) => onStageChange(item.id, Number(event.target.value))}>
                    {stages.map((stage, index) => <option key={stage.name} value={index}>{index + 1}. {stage.name}</option>)}
                  </select>
                </label>
                <code title={item.sha256}>SHA-256 {item.sha256}</code>
                <small>Processado {utc(item.processed_at_utc)}</small>
              </div>
              <div className="saved-case-actions">
                <button className="button secondary small" onClick={() => onOpen(item.id)}>
                  <FolderOpen size={14} /> Abrir
                </button>
                <button className="icon-button danger-icon" title="Excluir caso salvo" onClick={() => onDelete(item.id)}>
                  <Trash2 size={15} />
                </button>
              </div>
            </article>
          ))}
        </div>
      ) : (
        <Empty
          title="Nenhum caso salvo"
          body="Após analisar um arquivo, use “Salvar caso” nos resultados para guardar a análise e retomar o progresso depois."
          action="Nova análise"
          onClick={onNew}
        />
      )}
    </section>
  )
}

function Heading({
  eyebrow,
  title,
  subtitle,
  actions,
}: {
  eyebrow: string
  title: string
  subtitle: string
  actions?: ReactNode
}) {
  return (
    <div className="page-heading">
      <div>
        <div className="eyebrow">{eyebrow}</div>
        <h1>{title}</h1>
        <p>{subtitle}</p>
      </div>
      {actions && <div className="heading-actions">{actions}</div>}
    </div>
  )
}

function Dashboard({
  result,
  savedCount,
  recoveryConfigured,
  googleLinked,
  googleConfig,
  onGoogleLink,
  onCreateRecovery,
  goAnalyze,
  goCases,
  goGuide,
  goLibrary,
}: {
  result: AnalysisResult | null
  savedCount: number
  recoveryConfigured: boolean
  googleLinked: boolean
  googleConfig: GoogleConfig
  onGoogleLink: (credential: string) => Promise<void>
  onCreateRecovery: () => void
  goAnalyze: () => void
  goCases: () => void
  goGuide: () => void
  goLibrary: () => void
}) {
  const [googleLinkError, setGoogleLinkError] = useState('')
  const [googleLinkedNotice, setGoogleLinkedNotice] = useState('')
  const linkGoogle = async (credential: string) => {
    try {
      await onGoogleLink(credential)
      setGoogleLinkedNotice('Conta Google vinculada a este usuário local.')
      setGoogleLinkError('')
    } catch (error) {
      setGoogleLinkError(error instanceof Error ? error.message : 'Não foi possível vincular a conta Google.')
    }
  }
  return (
    <section className="page dashboard">
      <div className="hero">
        <div className="hero-copy">
          <div className="eyebrow">
            <span className="status-dot" /> {googleConfig.hosted_demo ? 'AMBIENTE DE DEMONSTRAÇÃO HOSPEDADO' : 'INVESTIGAÇÃO LOCAL E CONTROLADA'}
          </div>
          <h1>
            Investigue com método.
            <br />
            <em>Preserve cada evidência.</em>
          </h1>
          <p>
            Red Owl organiza a triagem inicial de arquivos EML e JSON e
            acompanha as etapas investigativas, mantendo a decisão nas mãos do
            analista.
          </p>
          <div className="hero-actions">
            <button
              className="button primary"
              onClick={goAnalyze}
            >
              <Upload size={16} /> Nova análise <ArrowRight size={16} />
            </button>
            <button className="button ghost" onClick={goGuide}>
              <BookOpen size={16} /> Abrir guia
            </button>
          </div>
        </div>

        <div className="hero-art">
          <OwlMark />
          <div className="orbit orbit-one" />
          <div className="orbit orbit-two" />
        </div>

        <div className="hero-foot">
          <span>
          <LockKeyhole /> {googleConfig.hosted_demo ? 'Casos no banco remoto' : 'Casos salvos localmente'}
          </span>
          <span>
            <Globe2 /> Consultas OSINT manuais
          </span>
          <span>
            <ShieldCheck /> Sem classificação automática
          </span>
        </div>
      </div>

      {!googleLinked && (
        <div className="recovery-prompt">
          <div>
            <b><ShieldAlert size={16} /> {recoveryConfigured ? 'Recuperação de senha configurada' : 'Configure a recuperação de senha'}</b>
            <p>
              {recoveryConfigured
                ? 'Se perdeu o código, gere outro. O código anterior será invalidado.'
                : 'Gere um código único e guarde-o fora deste computador. Sem ele, não será possível redefinir uma senha esquecida.'}
            </p>
          </div>
          <button className="button secondary small" onClick={onCreateRecovery}>
            {recoveryConfigured ? 'Gerar novo código' : 'Gerar código'}
          </button>
        </div>
      )}

      {!googleLinked && googleConfig.google_enabled && (
        <div className="google-link-prompt">
          <div><b>Vincule seu Google à conta local</b><p>Assim você entra com Google e mantém acesso aos casos já salvos nesta instalação.</p></div>
          <GoogleSignInButton clientId={googleConfig.google_client_id} text="signin_with" onCredential={linkGoogle} />
          {googleLinkError && <div className="error-banner">{googleLinkError}</div>}
          {googleLinkedNotice && <div className="success-banner">{googleLinkedNotice}</div>}
        </div>
      )}

      <div className="section-heading">
        <div>
          <div className="eyebrow">SESSÃO ATUAL</div>
          <h2>Visão geral</h2>
        </div>
        <span className="session-tag">
          <FolderOpen size={14} /> {savedCount} casos salvos
        </span>
      </div>

      <div className="metric-grid">
        <Metric
          icon={FileText}
          label="Evidências analisadas"
          value={result ? '1' : '0'}
          helper={result ? result.evidence.filename : 'Nenhuma nesta sessão'}
        />
        <Metric
          icon={Fingerprint}
          label="SHA-256"
          value={result ? 'Calculado' : '—'}
          helper={result ? 'Hash gerado localmente' : 'Após análise'}
        />
        <Metric
          icon={Activity}
          label="Indicadores extraídos"
          value={String(result?.summary.indicator_count || 0)}
          helper="Evidência atual"
        />
        <Metric
          icon={Paperclip}
          label="Anexos"
          value={String(result?.summary.attachment_count || 0)}
          helper="Nunca executados"
        />
      </div>

      <div className="feature-grid">
        <Feature
          icon={Search}
          title="Triagem sem execução"
          text="Leia cabeçalhos, MIME, JSON e indicadores sem abrir links ou carregar recursos."
          action="Iniciar análise"
          onClick={goAnalyze}
        />
        <Feature
          icon={CalendarClock}
          title="Fluxo investigativo"
          text="Percorra oito etapas, registre limites e volte a fases anteriores."
          action="Ver etapas"
          onClick={goGuide}
        />
        <Feature
          icon={Globe2}
          title="Fontes sob seu controle"
          text="Encontre ferramentas e consulte-as manualmente, sem envio automático."
          action="Explorar biblioteca"
          onClick={goLibrary}
        />
        <Feature
          icon={FolderOpen}
          title="Progresso salvo"
          text="Reabra uma análise e retome a etapa investigativa registrada localmente."
          action="Ver casos"
          onClick={goCases}
        />
      </div>

      <div className="method-note">
        <Info size={18} />
        <span>
          {googleConfig.hosted_demo
            ? <><b>Demo hospedada</b> Use apenas material fictício/sanitizado; os casos salvos ficam no PostgreSQL remoto e o plano gratuito não inclui backups automáticos.</>
            : <><b>Armazenamento local</b> Os casos salvos ficam no perfil deste computador. Ative a criptografia de disco e proteja os backups.</>}
        </span>
      </div>
    </section>
  )
}

function Metric({
  icon: Icon,
  label,
  value,
  helper,
}: {
  icon: any
  label: string
  value: string
  helper: string
}) {
  return (
    <article className="metric-card">
      <div className="metric-icon">
        <Icon size={18} />
      </div>
      <div className="metric-label">{label}</div>
      <strong>{value}</strong>
      <small>{helper}</small>
    </article>
  )
}

function Feature({
  icon: Icon,
  title,
  text,
  action,
  onClick,
}: {
  icon: any
  title: string
  text: string
  action: string
  onClick: () => void
}) {
  return (
    <article className="feature-card">
      <div className="feature-icon">
        <Icon size={20} />
      </div>
      <h3>{title}</h3>
      <p>{text}</p>
      <button className="text-button" onClick={onClick}>
        {action} <ArrowRight size={15} />
      </button>
    </article>
  )
}

function Empty({
  title,
  body,
  action,
  onClick,
}: {
  title: string
  body: string
  action: string
  onClick: () => void
}) {
  return (
    <div className="empty-state">
      <div>
        <File size={26} />
      </div>
      <h2>{title}</h2>
      <p>{body}</p>
      <button className="button primary" onClick={onClick}>
        {action} <ArrowRight size={16} />
      </button>
    </div>
  )
}

function Results({
  result: r,
  hostedDemo,
  onJson,
  onHtml,
  onNew,
  onSave,
  saving,
  saved,
  error,
}: {
  result: AnalysisResult
  hostedDemo: boolean
  onJson: () => void
  onHtml: () => void
  onNew: () => void
  onSave: () => void
  saving: boolean
  saved: boolean
  error: string
}) {
  const [tab, setTab] = useState('summary')

  return (
    <section className="page">
      <Heading
        eyebrow="ANÁLISE DA SESSÃO ATUAL"
        title="Resultados"
        subtitle={hostedDemo
          ? 'Achados extraídos pelo backend hospedado, com origem e tipo de informação.'
          : 'Achados extraídos localmente, com origem e tipo de informação.'}
        actions={
          <>
            <button
              className="button secondary small"
              onClick={onJson}
            >
              <Braces size={15} /> JSON
            </button>
            <button
              className="button secondary small"
              onClick={onHtml}
            >
              <FileCode2 size={15} /> HTML
            </button>
            <button
              className="button primary small"
              onClick={onSave}
              disabled={saving}
            >
              <Save size={15} />
              {saving ? 'Salvando…' : saved ? 'Salvar alterações' : 'Salvar caso'}
            </button>
          </>
        }
      />

      {error && <div className="error-banner"><AlertTriangle size={17} />{error}</div>}

      <div className="evidence-banner">
        <div className="evidence-file">
          <div className="file-badge">
            <FileText />
          </div>
          <div>
            <span className="eyebrow">EVIDÊNCIA ANALISADA</span>
            <b>{r.evidence.filename}</b>
            <small>
              {r.evidence.format.toUpperCase()} · {bytes(r.evidence.size_bytes)}{' '}
              · {utc(r.evidence.processed_at_utc)}
            </small>
          </div>
        </div>
        <div className="hash-field">
          <span>
            SHA-256 <Tag type="derived" />
          </span>
          <code>{r.evidence.sha256}</code>
        </div>
      </div>

      <div className="tabs">
        {[
          ['summary', 'Resumo'],
          ['indicators', 'Indicadores'],
          ['timeline', 'Linha do tempo'],
          ['details', 'Metadados'],
        ].map(([id, label]) => (
          <button
            key={id}
            className={tab === id ? 'selected' : ''}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'summary' && (
        <>
          <div className="result-stats">
            <Metric
              icon={Activity}
              label="Indicadores"
              value={String(r.summary.indicator_count)}
              helper="Extraídos"
            />
            <Metric
              icon={Paperclip}
              label="Anexos"
              value={String(r.summary.attachment_count)}
              helper="Não executados"
            />
            <Metric
              icon={Layers3}
              label="Campos"
              value={String(r.summary.field_count)}
              helper="Com procedência"
            />
          </div>

          <div className="result-grid">
            <div className="panel">
              <h3>
                <BadgeCheck size={17} /> Identificação
              </h3>
              {Object.entries(r.identity).length ? (
                Object.entries(r.identity).map(([key, value]) => (
                  <div className="data-row" key={key}>
                    <span>{key.replaceAll('_', ' ')}</span>
                    <b>{value.join(', ')}</b>
                    <Tag type="observed" />
                  </div>
                ))
              ) : (
                <p className="muted">
                  Este formato não possui cabeçalhos de e-mail.
                </p>
              )}
            </div>

            <div className="panel">
              <h3>
                <AlertTriangle size={17} /> Alertas descritivos
              </h3>
              {r.alerts.map((alert, index) => (
                <div className="alert-row" key={index}>
                  <b>{alert.title}</b>
                  <p>{alert.detail}</p>
                  <Tag type={alert.classification} />
                </div>
              ))}
            </div>
          </div>

          <div className="panel">
            <h3>
              <ShieldAlert size={17} /> Limitações
            </h3>
            <ul className="plain-list">
              {r.limitations.map((limitation) => (
                <li key={limitation}>{limitation}</li>
              ))}
            </ul>
          </div>
        </>
      )}

      {tab === 'indicators' && (
        <div className="indicators-grid">
          {Object.entries(r.indicators).map(([kind, items]) => (
            <article className="panel indicator-card" key={kind}>
              <h3>
                {kind === 'emails' ? (
                  <Mail />
                ) : kind === 'domains' ? (
                  <Globe2 />
                ) : kind === 'urls' ? (
                  <Link2 />
                ) : kind === 'hashes' ? (
                  <Hash />
                ) : (
                  <Network />
                )}
                {labels[kind] || kind}
                <span>{items.length}</span>
              </h3>

              {items.length ? (
                items.map((item, index) => (
                  <div className="indicator-item" key={index}>
                    <code>{item.value}</code>
                    <small>{item.source}</small>
                    <Tag type={item.classification} />
                  </div>
                ))
              ) : (
                <p className="muted">Nenhum valor identificado.</p>
              )}
            </article>
          ))}
        </div>
      )}

      {tab === 'timeline' && (
        <div className="panel timeline-panel">
          <h3>
            <Clock3 size={17} /> Eventos identificados
          </h3>

          {r.timeline.length ? (
            <div className="event-list">
              {r.timeline.map((event, index) => (
                <article className="event-item" key={index}>
                  <div className="event-dot" />
                  <div>
                    <div className="event-title">
                      {event.event}
                      <Tag type={event.classification} />
                    </div>
                    <p>{event.utc ? utc(event.utc) : event.original}</p>
                    {event.utc && (
                      <small>Valor original: {event.original}</small>
                    )}
                    <small>Fonte: {event.source}</small>
                    {event.note && <small>{event.note}</small>}
                  </div>
                </article>
              ))}
            </div>
          ) : (
            <p className="muted">Não foram identificadas datas.</p>
          )}

          <p className="note-text">
            Datas declaradas no conteúdo não recebem fuso presumido.
          </p>
        </div>
      )}

      {tab === 'details' && (
        <div className="details-grid">
          <div className="panel">
            <h3>
              <Layers3 size={17} /> Campos e cabeçalhos
            </h3>
            <div className="scroll-list">
              {r.fields.length ? (
                r.fields.map((field, index) => (
                  <div className="field-row" key={index}>
                    <div>
                      <b>{field.name}</b>
                      <code>{String(field.value)}</code>
                    </div>
                    <small>{field.source || field.path}</small>
                    <Tag type={field.classification} />
                  </div>
                ))
              ) : (
                <p className="muted">Nenhum campo identificado.</p>
              )}
            </div>
          </div>

          <div className="panel">
            <h3>
              <Database size={17} /> MIME e anexos
            </h3>
            {r.mime_parts.map((part, index) => (
              <div className="data-row" key={index}>
                <span>
                  Parte {part.part} · {part.content_type}
                </span>
                <b>{part.filename || part.disposition || 'conteúdo'}</b>
                <small>{bytes(part.size_bytes)}</small>
              </div>
            ))}
            {r.attachments.map((attachment, index) => (
              <div className="attachment-row" key={index}>
                <Paperclip size={17} />
                <div>
                  <b>{attachment.filename}</b>
                  <small>
                    {attachment.mime_type} · {bytes(attachment.size_bytes)}
                  </small>
                  <code>SHA-256 {attachment.sha256}</code>
                </div>
                <Tag type="derived" />
              </div>
            ))}
            {!r.mime_parts.length && !r.attachments.length && (
              <p className="muted">Sem partes MIME ou anexos.</p>
            )}
          </div>

          {r.authentication && (
            <div className="panel wide">
              <h3>
                <ShieldCheck size={17} /> Autenticação declarada
              </h3>
              {r.authentication.length ? (
                r.authentication.map((auth, index) => (
                  <div className="data-row" key={index}>
                    <span>{auth.mechanism.toUpperCase()}</span>
                    <b>{auth.result.toUpperCase()}</b>
                    <small>{auth.context}</small>
                    <Tag type="observed" />
                  </div>
                ))
              ) : (
                <p className="muted">
                  Nenhum resultado em Authentication-Results.
                </p>
              )}
              <p className="muted">
                Sem consulta DNS ou validação criptográfica independente.
              </p>
            </div>
          )}
        </div>
      )}

      <div className="correlation-panel">
        <div className="section-heading">
          <div>
            <div className="eyebrow">ELOS INTERNOS AO ARQUIVO</div>
            <h2>Correlações</h2>
          </div>
          <span className="count-tag">
            {r.correlations.length} relações justificadas
          </span>
        </div>

        {r.correlations.length ? (
          r.correlations.map((correlation, index) => (
            <div className="correlation-row" key={index}>
              <div className="correlation-icon">
                <Link2 size={17} />
              </div>
              <div>
                <b>
                  {correlation.value || correlation.url}{' '}
                  {correlation.domain && <>→ {correlation.domain}</>}
                </b>
                <p>{correlation.justification}</p>
                <small>Origem: {correlation.sources.join(' · ')}</small>
              </div>
              <Tag type={correlation.classification} />
            </div>
          ))
        ) : (
          <div className="muted-block">
            Não foram encontradas relações internas suficientes.
          </div>
        )}
      </div>

      <div className="sources-panel">
        <h3>
          <Globe2 size={17} /> Fontes sugeridas para consulta manual
        </h3>
        <p>Nenhum indicador foi enviado a esses serviços.</p>
        {Object.entries(r.suggested_sources).map(([kind, names]) =>
          names.length > 0 ? (
            <div className="suggestion-row" key={kind}>
              <b>{labels[kind] || kind}</b>
              <span>
                {names.map((name) => (
                  <a
                    key={name}
                    href={toolUrl[name] || '#'}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {name} <ExternalLink size={12} />
                  </a>
                ))}
              </span>
            </div>
          ) : null,
        )}
      </div>

      <div className="results-bottom">
        <button className="button secondary" onClick={onNew}>
          <ArrowLeft size={15} /> Nova análise
        </button>
        <span>Resultados disponíveis somente durante esta sessão.</span>
      </div>
    </section>
  )
}

function Tag({ type }: { type: string }) {
  return (
    <span className={`classification ${type}`}>
      {type === 'observed'
        ? 'Observado'
        : type === 'derived'
          ? 'Derivado'
          : 'A validar'}
    </span>
  )
}

function Guide({
  selected,
  onSelect,
}: {
  selected: number
  onSelect: (i: number) => void
}) {
  const stage = stages[selected]
  const Icon = stage.icon

  return (
    <section className="page">
      <Heading
        eyebrow="FLUXO OPERACIONAL"
        title="Guia de investigação"
        subtitle="Oito etapas reproduzíveis. Retorne a fases anteriores quando novos dados surgirem."
      />

      <div className="timeline-nav">
        {stages.map((item, index) => {
          const StageIcon = item.icon

          return (
            <button
              key={item.name}
              className={`stage-step ${selected === index ? 'active' : ''} ${index < selected ? 'complete' : ''}`}
              onClick={() => onSelect(index)}
            >
              <span className="step-number">
                {index < selected ? <Check size={14} /> : index + 1}
              </span>
              <StageIcon size={17} />
              <b>{item.name}</b>
            </button>
          )
        })}
      </div>

      <div className="guide-card">
        <div className="guide-step-head">
          <div className="guide-big-icon">
            <Icon size={24} />
          </div>
          <div>
            <div className="eyebrow">
              ETAPA {String(selected + 1).padStart(2, '0')} / 08
            </div>
            <h2>{stage.name}</h2>
            <p>{stage.subtitle}</p>
          </div>
          <div className="guide-step-controls">
            <button
              className="icon-button"
              disabled={!selected}
              onClick={() => onSelect(selected - 1)}
              aria-label="Etapa anterior"
            >
              <ArrowLeft size={17} />
            </button>
            <button
              className="icon-button"
              disabled={selected === 7}
              onClick={() => onSelect(selected + 1)}
              aria-label="Próxima etapa"
            >
              <ArrowRight size={17} />
            </button>
          </div>
        </div>

        <div className="goal-strip">
          <b>Objetivo</b>
          <span>{stage.goal}</span>
        </div>

        <div className="guide-content-grid">
          <div className="panel">
            <h3>
              <ListChecks size={17} /> Procedimentos
            </h3>
            <ol className="procedure-list">
              {stage.steps.map((step, index) => (
                <li key={step}>
                  <span>{String(index + 1).padStart(2, '0')}</span>
                  {step}
                </li>
              ))}
            </ol>

            {stage.command && (
              <div className="command-box">
                <span>EXEMPLO LOCAL</span>
                <code>{stage.command}</code>
                <button
                  onClick={() =>
                    navigator.clipboard?.writeText(stage.command!)
                  }
                >
                  <ClipboardCheck size={14} /> Copiar
                </button>
              </div>
            )}
          </div>

          <aside className="guide-side">
            <div className="caution-card">
              <AlertTriangle size={17} />
              <div>
                <b>Cuidado metodológico</b>
                <p>{stage.caution}</p>
              </div>
            </div>
          </aside>
        </div>

        <div className="guide-footer">
          <span>Etapa {selected + 1} de 8</span>
          <div className="progress-track">
            <i style={{ width: `${((selected + 1) / 8) * 100}%` }} />
          </div>
          <button
            className="text-button"
            onClick={() => onSelect(selected === 7 ? 0 : selected + 1)}
          >
            {selected === 7 ? 'Voltar ao início' : 'Próxima etapa'}
            <ArrowRight size={15} />
          </button>
        </div>
      </div>

      <div className="guide-note">
        <Info size={16} />
        <span>
          O fluxo é metodológico; a consulta a fontes externas permanece manual.
        </span>
      </div>
    </section>
  )
}

function Library({
  search,
  setSearch,
  tools: items,
  open,
  setOpen,
}: {
  search: string
  setSearch: (s: string) => void
  tools: (typeof tools)[number][]
  open: string | null
  setOpen: (s: string | null) => void
}) {
  const tips = [
    'Preserve o original e trabalhe em uma cópia.',
    'Calcule o hash antes da análise.',
    'Registre datas e consultas em UTC.',
    'Não abra URLs suspeitas nem execute anexos.',
    'Uma consulta de reputação isolada não determina legitimidade.',
    'Registre as fontes e preserve divergências.',
    'Ausência de registros não significa ausência de atividade.',
    'Separe fatos de inferências e hipóteses.',
  ]

  return (
    <section className="page">
      <Heading
        eyebrow="FONTES DE CONSULTA"
        title="Biblioteca OSINT"
        subtitle="Ferramentas para apoiar a investigação. Consultas são manuais e o Red Owl não transmite indicadores."
      />

      <div className="library-banner">
        <Globe2 size={19} />
        <div>
          <b>Consulta sob controle do investigador</b>
          <span>
            Confira escopo, data e política do serviço antes de enviar qualquer
            indicador.
          </span>
        </div>
      </div>

      <div className="library-toolbar">
        <div className="search-box">
          <Search size={16} />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Buscar ferramenta, etapa ou finalidade"
          />
          <span>{items.length}</span>
        </div>
      </div>

      <div className="library-grid">
        {items.map(([name, description, stage, url]) => (
          <article className="library-card" key={name}>
            <div className="library-card-top">
              <div className="library-icon">
                <Globe2 size={18} />
              </div>
            </div>
            <h3>{name}</h3>
            <p>{description}</p>
            <div className="library-stage">
              <span>Etapa</span>
              <b>{stage}</b>
            </div>
            <a
              className="external-link"
              href={url}
              target="_blank"
              rel="noreferrer"
            >
              Abrir fonte <ExternalLink size={14} />
            </a>
          </article>
        ))}
      </div>

      {!items.length && (
        <div className="empty-state small-empty">
          <h3>Nenhuma ferramenta encontrada</h3>
          <p>Tente buscar por nome ou etapa.</p>
        </div>
      )}

      <div className="guide-section-heading">
        <div className="eyebrow">CONSULTA RÁPIDA</div>
        <h2>Dicas operacionais</h2>
      </div>

      <div className="tips-grid">
        {tips.map((tip) => (
          <div className="tip-row" key={tip}>
            <Check size={16} />
            {tip}
          </div>
        ))}
      </div>

      <div className="guide-section-heading glossary-heading">
        <div className="eyebrow">TERMOS TÉCNICOS</div>
        <h2>Glossário</h2>
        <p>Definições para consulta durante a análise.</p>
      </div>

      <div className="glossary-list">
        {glossary.map(([term, definition]) => (
          <article className="glossary-item" key={term}>
            <button onClick={() => setOpen(open === term ? null : term)}>
              <span>
                <CircleHelp size={16} />
                {term}
              </span>
              {open === term ? <X size={15} /> : <ChevronRight size={15} />}
            </button>
            {open === term && <p>{definition}</p>}
          </article>
        ))}
      </div>

    </section>
  )
}

export default App
