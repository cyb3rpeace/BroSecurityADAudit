export type GuideBlock =
  | { kind: "p"; text: string }
  | { kind: "steps"; items: string[] }
  | { kind: "list"; items: string[] }
  | { kind: "note"; text: string }
  | { kind: "code"; label: string; text: string }
  | { kind: "queries"; items: { name: string; why: string }[] }

export type GuideArticle = {
  id: string
  group: string
  title: string
  summary: string
  blocks: GuideBlock[]
}

export type GuideGroup = { id: string; title: string }

const ruGroups: GuideGroup[] = [
  { id: "start", title: "С чего начать" },
  { id: "scan", title: "Сканирование AD" },
  { id: "paths", title: "Пути атак" },
  { id: "hunting", title: "Threat Hunting" },
  { id: "admin", title: "Администрирование" },
]

const ruArticles: GuideArticle[] = [
  {
    id: "start",
    group: "start",
    title: "Как пользоваться справочником",
    summary: "Содержание слева, поиск по всей инструкции и карточки проверок внизу страницы.",
    blocks: [
      { kind: "p", text: "Справочник разделён по задачам. Выберите раздел слева или найдите слово: «BloodHound», «LDAPS», «ESC1», «Kerberoast», «сборщик». Открытый раздел остаётся в адресе страницы, ссылку можно передать коллеге." },
      { kind: "list", items: [
        "С чего начать — компания, роли и чем разделы меню отличаются друг от друга.",
        "Сканирование AD — подключение к каталогу и чтение отчёта BroSec.",
        "Пути атак — сбор SharpHound, загрузка ZIP в BloodHound и готовые запросы.",
        "Threat Hunting — сбор с компьютеров, расследование и границы доказательств.",
        "Каталог проверок внизу страницы — что означает конкретная находка и что передать администраторам.",
      ] },
      { kind: "note", text: "Сканирование BroSec и граф BloodHound — разные контуры. Отчёт сканирования не наполняет пути атак. Пути атак появляются только после загрузки ZIP SharpHound в BloodHound выбранной компании." },
    ],
  },
  {
    id: "map",
    group: "start",
    title: "Компания, роли и карта разделов",
    summary: "Сначала выберите компанию в шапке. Данные одной компании не видны в другой.",
    blocks: [
      { kind: "p", text: "В шапке выберите активную компанию. Все вкладки ниже показывают только её данные. Суперадминистратор может переключать компании. Администратор компании работает в своей компании. Наблюдатель видит результаты, но не запускает сбор и не открывает BloodHound." },
      { kind: "list", items: [
        "Обзор — сводка открытых находок и состояние последней проверки.",
        "Каталог — объекты, прочитанные из Active Directory.",
        "Инциденты и Учетные записи — замечания по людям, службам и парольным политикам.",
        "Пути атак — оригинальный BloodHound CE для выбранной компании.",
        "Устройства — компьютеры, устаревшие ОС, LAPS и пустые подразделения.",
        "Отчеты — сравнение сканирований и выгрузка.",
        "Сканирование — запуск проверки каталога по LDAP.",
        "ThreatHunting — сборщики Windows и Linux, импорт архивов и расследование.",
        "Настройки — контроллер домена, учётная запись чтения, почта и пользователи.",
      ] },
    ],
  },
  {
    id: "ldap",
    group: "scan",
    title: "Подключение к домену",
    summary: "Для сканирования BroSec достаточно учётной записи с правом чтения каталога.",
    blocks: [
      { kind: "steps", items: [
        "Откройте Настройки и укажите DNS-имя контроллера домена этой компании.",
        "Учётную запись задайте как DOMAIN\\user или user@domain. Это учётная запись того же домена.",
        "Выберите LDAPS 636, если на контроллере есть сертификат. LDAP 389 используйте только внутри доверенной сети: канал не шифруется.",
        "Сохраните параметры и откройте Сканирование. Запускайте проверку в согласованное окно: чтение каталога создаёт LDAP-трафик.",
      ] },
      { kind: "p", text: "Права администратора домена для этого сканирования не нужны. Реестр, время, SYSVOL и список установленных программ сервер читает отдельно по WinRM, если этот канал настроен. Значения cpassword BroSec не расшифровывает." },
      { kind: "note", text: "Эта учётная запись не используется BloodHound. Сбор путей атак выполняется сборщиком SharpHound на компьютере в домене и загружается отдельно." },
    ],
  },
  {
    id: "scan-read",
    group: "scan",
    title: "Что показывает сканирование",
    summary: "Отчёт описывает состояние каталога. Он не строит цепочку от пользователя до администратора домена.",
    blocks: [
      { kind: "list", items: [
        "Учетные записи: пароли, блокировка, служебные записи, точечные политики.",
        "Устройства: устаревшие ОС, возраст пароля компьютера, покрытие LAPS без чтения самого пароля, пустые подразделения.",
        "Признаки делегирования, SPN и опасных шаблонов сертификатов — как замечания сканирования, без графа.",
        "Группы: пустые, слишком большие и слишком глубоко вложенные. Полный список участников в этот отчёт не выгружается.",
        "DNS: свойства зоны без содержимого записей.",
        "Контроллеры: процессор, память, диск и счётчики входов за сутки, без текста чужих сессий.",
      ] },
      { kind: "p", text: "Карточку находки откройте из Инцидентов или Обзора. В справочнике, в каталоге проверок, есть пояснение простым языком, техническая формулировка и текст, который можно скопировать администраторам. Отсутствие замечания не доказывает, что атака невозможна: сканирование не видит сессии, локальных администраторов и цепочки ACL так, как их видит BloodHound." },
    ],
  },
  {
    id: "paths-overview",
    group: "paths",
    title: "Пути атак: как устроен BloodHound",
    summary: "Во вкладке открывается оригинальный BloodHound CE. Второй пароль вводить не нужно.",
    blocks: [
      { kind: "p", text: "Выберите компанию и откройте Пути атак. BroSec сам открывает BloodHound этой компании. Для компании без настроенной интеграции вместо окна будет сообщение «BloodHound CE не настроен»." },
      { kind: "list", items: [
        "Explore — поиск объекта, построение пути и готовые Cypher-запросы.",
        "Quick Upload — загрузка ZIP, который создал SharpHound.",
        "Download Collectors — официальный сборщик SharpHound той же версии, что и сервер.",
        "Profile — профиль BloodHound. Это пункт левого меню BloodHound, а не профиль пользователя BroSec в шапке.",
        "Administration — состояние загрузки и данные графа.",
      ] },
      { kind: "p", text: "Кнопки над окном: Перезагрузить обновляет окно, На весь экран разворачивает его, Открыть отдельно открывает тот же BloodHound в новой вкладке. Если окно пустое, используйте одну из этих кнопок." },
      { kind: "note", text: "Все, кому разрешено открыть вкладку компании, работают в одной служебной учётной записи BloodHound. Загруженный граф виден коллегам этой же компании. В другую компанию он не попадает." },
    ],
  },
  {
    id: "paths-collect",
    group: "paths",
    title: "Сбор информации с домена",
    summary: "SharpHound читает каталог и компьютеры и складывает результат в один ZIP.",
    blocks: [
      { kind: "steps", items: [
        "Согласуйте окно аудита. Сбор создаёт запросы LDAP к контроллеру и обращения к компьютерам домена.",
        "В BroSec выберите компанию, которую проверяете, и откройте Пути атак.",
        "В левом меню BloodHound откройте Download Collectors и скачайте SharpHound для Windows. Берите сборщик отсюда, чтобы его версия совпадала с сервером.",
        "Перенесите архив на компьютер, который состоит в проверяемом домене и имеет сетевой доступ к контроллеру. Для сессий и локальных групп с этого же компьютера должен быть доступ к рабочим станциям и серверам.",
        "Распакуйте архив в отдельный каталог, например C:\\Audit\\SharpHound. Откройте PowerShell в этом каталоге.",
        "Запустите сбор от учётной записи, которой разрешено читать каталог. Для локальных администраторов, RDP и сессий этой записи нужен доступ к компьютерам. Не оставляйте постоянный интерактивный вход администратора домена на рабочей станции.",
        "Дождитесь завершения. В каталоге вывода появится ZIP. Его имя содержит BloodHound. Этот файл и нужно загружать, не распаковывая.",
      ] },
      { kind: "code", label: "Полный снимок для путей атак и AD CS", text: ".\\SharpHound.exe -c All --zipfilename \"Company\" --outputdirectory C:\\Audit\\BloodHound" },
      { kind: "p", text: "Режим All собирает объекты, членство, ACL, сессии, локальные группы, доверия и службы сертификатов AD CS. Режим DCOnly быстрее, но читает в основном контроллер и пропускает сессии, локальных администраторов и значительную часть путей. Для отчёта о путях атак используйте All." },
      { kind: "list", items: [
        "Сессии — снимок на момент запуска. Чтобы увидеть утренние входы администраторов, повторите сбор в рабочее время.",
        "Компьютер, выключенный во время сбора, не попадёт в локальные группы и сессии.",
        "Не копируйте ZIP в общую папку с широким доступом: внутри структура каталога, группы, права и сведения о сертификатах.",
        "Сверьте, что сбор шёл в том домене, который выбран в BroSec. Чужой ZIP загружать в эту компанию нельзя.",
      ] },
    ],
  },
  {
    id: "paths-upload",
    group: "paths",
    title: "Загрузка ZIP в систему",
    summary: "Файл загружается в BloodHound компании через Quick Upload. Импорт нужно дождаться.",
    blocks: [
      { kind: "steps", items: [
        "В BroSec снова выберите ту же компанию и откройте Пути атак.",
        "В левом меню BloodHound выберите Quick Upload.",
        "Перетащите ZIP SharpHound в окно загрузки или выберите его с диска. Не загружайте отдельные JSON, если ZIP уже собран: в нём полный комплект файлов.",
        "Дождитесь окончания задания. Пока импорт идёт, граф неполный, а запросы дают промежуточный результат.",
        "Откройте Explore и найдите Domain Admins. Группа и участники должны открыться. Если поиск пустой, импорт ещё не закончился или ZIP собран не из того домена.",
      ] },
      { kind: "p", text: "Повторная загрузка обновляет данные этой компании. Она не создаёт вторую компанию и не переносит граф в другую. Ошибки по отдельным файлам смотрите в том же окне загрузки и в Administration. Архив после проверки храните по правилам компании: это чувствительные данные каталога." },
      { kind: "note", text: "Старая загрузка ZIP в собственный граф BroSec больше не наполняет вкладку. Рабочий путь один: SharpHound → ZIP → Quick Upload в BloodHound выбранной компании." },
    ],
  },
  {
    id: "paths-queries",
    group: "paths",
    title: "Какие запросы показывают пути атак",
    summary: "Имена ниже совпадают с меню готовых запросов BloodHound. Интерфейс запросов на английском.",
    blocks: [
      { kind: "steps", items: [
        "Откройте Explore. Вкладка SEARCH ищет пользователя, компьютер или группу по имени.",
        "Вкладка PATHFINDING строит путь: слева начальный объект, справа цель. Для цели укажите группу Domain Admins или другой объект Tier Zero.",
        "Вкладка CYPHER открывает готовые запросы. Найдите пункт с именем из списка и запустите его. Текст запроса подставляется сам, писать Cypher вручную не нужно.",
      ] },
      { kind: "p", text: "Tier Zero и High Value — объекты, потеря которых означает контроль домена: администраторы домена, контроллеры, часть прав на домен. BloodHound помечает их сам. Пустой результат не доказывает безопасность: сбор мог не увидеть выключенные компьютеры, а сессии уже могли закончиться." },
      { kind: "queries", items: [
        { name: "Shortest paths to Domain Admins", why: "Самые короткие цепочки прав и членства до группы администраторов домена." },
        { name: "Shortest paths to Tier Zero / High Value targets", why: "Короткие пути до всех объектов, которых BloodHound считает критичными, а не только до Domain Admins." },
        { name: "Paths from Domain Users to Tier Zero / High Value targets", why: "Где обычный пользователь домена уже связан правами с критичным объектом." },
        { name: "Shortest paths from Domain Users to Tier Zero / High Value targets", why: "Только кратчайшие из таких цепочек, удобно для первого просмотра." },
        { name: "Principals with DCSync privileges", why: "Учётные записи и группы, которые могут запросить у контроллера данные для воспроизведения паролей домена." },
        { name: "Domain Admins logons to non-Domain Controllers", why: "Где администратор домена входил на обычный компьютер. Такой компьютер становится шагом к краже его сессии." },
        { name: "Computers where Domain Users are local administrators", why: "Компьютеры, на которых любой пользователь домена — локальный администратор." },
        { name: "Workstations where Domain Users can RDP", why: "Рабочие станции с удалённым входом для обычных пользователей домена." },
        { name: "Servers where Domain Users can RDP", why: "Серверы с тем же правом удалённого входа." },
        { name: "Dangerous privileges for Domain Users groups", why: "Опасные права, выданные группе Domain Users, а не отдельному человеку." },
        { name: "Shortest paths to systems trusted for unconstrained delegation", why: "Пути к компьютерам с неограниченным делегированием. Компрометация такого компьютера опасна для обращающихся к нему учётных записей." },
        { name: "Shortest paths to Domain Admins from Kerberoastable users", why: "Цепочка от учётных записей со слабым сервисным паролем Kerberos до администраторов домена." },
        { name: "Kerberoastable members of Tier Zero / High Value groups", why: "Критичные учётные записи, у которых есть SPN и которые поэтому можно атаковать подбором пароля по билету Kerberos." },
        { name: "All Kerberoastable users", why: "Полный список учётных записей с SPN. Начните с тех, кто входит в привилегированные группы." },
        { name: "AS-REP Roastable users (DontReqPreAuth)", why: "Учётные записи, которым не требуется предварительная проверка Kerberos. Их пароль можно подбирать без взаимодействия с пользователем." },
        { name: "Principals with foreign domain group membership", why: "Объекты чужого домена внутри групп этого домена. Так видна лишняя связь через доверие." },
        { name: "Map domain trusts", why: "Карта доверий. Смотрите вместе с запросом о довериях с опасной конфигурацией ниже." },
      ] },
    ],
  },
  {
    id: "paths-adcs",
    group: "paths",
    title: "Запросы по центру сертификации AD CS",
    summary: "Эти запросы видны, только если сбор шёл в режиме All и в домене есть центр сертификации.",
    blocks: [
      { kind: "p", text: "AD CS выпускает сертификаты, которыми можно войти в домен. Ошибка в шаблоне или в правах центра сертификации даёт путь к учётной записи администратора без подбора его пароля. Откройте те же готовые запросы во вкладке CYPHER. Имена на английском, как в меню." },
      { kind: "queries", items: [
        { name: "PKI hierarchy", why: "Дерево центров сертификации и шаблонов. Начните с него, чтобы понять, что вообще собрано." },
        { name: "Public Key Services container", why: "Контейнер служб открытых ключей и кто имеет на него права." },
        { name: "Enrollment rights on published certificate templates", why: "Кто может запросить сертификат по опубликованному шаблону." },
        { name: "Enrollment rights on published ESC1 certificate templates", why: "Шаблоны, где заявитель может подставить чужое имя. Это путь к сертификату администратора." },
        { name: "Enrollment rights on published ESC2 certificate templates", why: "Шаблоны с правом выступать от имени любого объекта." },
        { name: "Enrollment rights on published enrollment agent certificate templates", why: "Шаблоны агента регистрации: владелец такого сертификата запрашивает сертификаты для других людей." },
        { name: "Enrollment rights on published certificate templates with no security extension", why: "Шаблоны без расширения, которое связывает сертификат с конкретным пользователем." },
        { name: "Compromising permissions on ADCS nodes (ESC5)", why: "Права на объекты AD CS, достаточные, чтобы изменить шаблоны или центр сертификации." },
        { name: "Enrollment rights on certificate templates published to Enterprise CA with User Specified SAN enabled (ESC6)", why: "Центр сертификации разрешает указать произвольное имя в запросе." },
        { name: "CA Administrators and CA Managers (ESC7)", why: "Администраторы центра сертификации, которые управляют выпуском сертификатов." },
        { name: "Enrollment rights on certificate templates published to Enterprise CA with vulnerable HTTP(S) endpoint (ESC8)", why: "Веб-регистрация центра сертификации, через которую возможен релей аутентификации." },
        { name: "Enrollment rights on certificate templates published to Enterprise CA with vulnerable RPC endpoint (ESC11)", why: "RPC-регистрация с тем же классом риска." },
        { name: "Enrollment rights on certificate templates published to Enterprise CA with disabled security extension (ESC16)", why: "На центре сертификации отключена проверка расширения безопасности сертификата." },
        { name: "Domain controllers with weak certificate binding enabled", why: "Контроллеры слабо связывают сертификат с учётной записью." },
        { name: "Domain controllers with UPN certificate mapping enabled", why: "Контроллеры сопоставляют сертификат по UPN. Ошибка в имени сертификата становится входом в чужую учётную запись." },
        { name: "Non-default permissions on IssuancePolicy nodes", why: "Нестандартные права на политики выпуска." },
        { name: "Enrollment rights on CertTemplates with OIDGroupLink", why: "Шаблоны, которые через политику выпуска добавляют человека в группу." },
      ] },
      { kind: "note", text: "Запрос показывает, кто имеет опасное право. Исправление — сузить шаблон, убрать лишних с права Enroll и согласовать изменение с владельцем центра сертификации до отключения рабочих сертификатов." },
    ],
  },
  {
    id: "paths-settings",
    group: "paths",
    title: "Запросы по уязвимым настройкам",
    summary: "Эти настройки не всегда рисуют длинный путь, но ими пользуются, чтобы этот путь появился.",
    blocks: [
      { kind: "p", text: "Запускайте их там же: Explore → CYPHER → готовый запрос. Результат — список объектов. Откройте объект и посмотрите, в какие группы он входит и до каких компьютеров у него есть права." },
      { kind: "queries", items: [
        { name: "Principals with DES-only Kerberos authentication", why: "Учётные записи, которым разрешён только устаревший DES. Такой пароль подбирается значительно легче." },
        { name: "Principals with weak supported Kerberos encryption types", why: "Разрешены слабые типы шифрования Kerberos, включая RC4." },
        { name: "Principals with passwords stored using reversible encryption", why: "Пароль можно восстановить из хранилища, а не только подобрать." },
        { name: "Users which do not require password to authenticate", why: "Учётные записи с пустым паролем." },
        { name: "Users with passwords not rotated in over 1 year", why: "Пароль не менялся больше года. Для сервисных записей из списка Kerberoastable это особенно важно." },
        { name: "Tier Zero / High Value users with non-expiring passwords", why: "Критичные учётные записи с бессрочным паролем." },
        { name: "Enabled Tier Zero / High Value principals inactive for 60 days", why: "Критичные учётные записи, которыми 60 дней никто не пользовался. Их часто забывают отключить." },
        { name: "Tier Zero / High Value enabled users not requiring smart card authentication", why: "Критичные пользователи входят паролем, хотя для такой роли ожидается смарт-карта." },
        { name: "Computers with unsupported operating systems", why: "Системы без обновлений безопасности. Локальный администратор на такой системе — удобный шаг в пути." },
        { name: "Computers not requiring inbound SMB signing", why: "Компьютеры принимают SMB без подписи. Это условие для ретрансляции аутентификации." },
        { name: "DCs vulnerable to NTLM relay to LDAP attacks", why: "Контроллеры, на которых такая ретрансляция в LDAP возможна." },
        { name: "All coerce and NTLM relay edges", why: "Связи, где компьютер можно заставить обратиться к атакующему, а затем ретранслировать его аутентификацию." },
        { name: "Computers with the WebClient running", why: "Служба WebClient включена. Она участвует в сценариях принуждения к аутентификации." },
        { name: "ESC8-vulnerable Enterprise CAs", why: "Центры сертификации с уязвимой веб-регистрацией. Пара к запросу ESC8 выше." },
        { name: "ESC11-vulnerable Enterprise CAs", why: "Центры сертификации с уязвимой RPC-регистрацией." },
        { name: "Cross-forest trusts with abusable configuration", why: "Доверия между лесами, в конфигурации которых есть лишние права." },
        { name: "Domains where any user can join a computer to the domain", why: "Любой пользователь может ввести в домен свой компьютер и дальше использовать его в атаке." },
        { name: "Nested groups within Tier Zero / High Value", why: "Вложенные группы внутри критичных. Через них членство администратора получают неожиданные люди." },
        { name: "Tier Zero principals without AdminSDHolder protection", why: "Критичные объекты без защиты AdminSDHolder. Их права проще изменить незаметно." },
        { name: "Computers where Domain Users can read LAPS passwords", why: "Обычные пользователи могут прочитать локальный пароль администратора, который хранит LAPS." },
      ] },
    ],
  },
  {
    id: "paths-limits",
    group: "paths",
    title: "Как читать результат и чего граф не показывает",
    summary: "Граф — модель прав на момент сбора, а не журнал уже совершённой атаки.",
    blocks: [
      { kind: "list", items: [
        "Ребро — возможность, а не доказательство, что ею воспользовались. Для факта входа смотрите журналы на вкладке Threat Hunting.",
        "HasSession живёт только в том сборе, где пользователь был залогинен. Повторите сбор, если картина сессий выглядит пустой.",
        "Выключенный компьютер и компьютер в другом сетевом сегменте могут отсутствовать в локальных группах.",
        "Готовый запрос без строк означает «в загруженном снимке таких объектов нет», а не «в домене этого не бывает».",
        "Исправление проверяйте новым сбором и новой загрузкой ZIP. Старый граф сам не обновляется после изменения в AD.",
        "Не выгружайте скриншоты путей за пределы команды аудита: на них видны имена учётных записей и цепочки прав.",
      ] },
    ],
  },
  {
    id: "hunting-navigation",
    group: "hunting",
    title: "Threat Hunting: четыре раздела",
    summary: "Сбор с компьютеров, а не с каталога. Результат — архив и расследование по его строкам.",
    blocks: [
      { kind: "list", items: [
        "Штаб безопасности — оперативный срез архивов и приоритеты.",
        "Анализ и расследования — поиск, фильтры, исходные строки и решение аналитика.",
        "Аналитика и отчёты — распределение приоритетов и объём данных.",
        "Сбор и импорт — профили сборщиков, инструкции GPO и Ansible, загрузка ZIP и история.",
      ] },
      { kind: "steps", items: [
        "Выберите компанию и создайте профиль сбора.",
        "Скачайте сборщик и выполните его на одном согласованном компьютере.",
        "Проверьте архив, источник и номер строки каждой находки.",
        "Только после этого расширяйте сбор на группу компьютеров.",
      ] },
      { kind: "note", text: "Отсутствие находок не доказывает безопасность. Статусы «подтверждено», «легитимно» и «недостаточно данных» ставит аналитик. Риск-балл только задаёт очередь проверки." },
    ],
  },
  {
    id: "hunting-coverage",
    group: "hunting",
    title: "Что входит в сборщик",
    summary: "Нормализованный снимок процессов и сети не заменяет полную историю событий.",
    blocks: [
      { kind: "p", text: "Windows-сборщик сохраняет сведения о хосте, процессах, соединениях, службах, заданиях и автозапуске, а также ограниченный срез журналов Security, PowerShell и RDP. Linux-сборщик сохраняет хост, процессы, соединения и ограниченный набор cron, systemd и метаданных SUID/SGID. Пункты со статусом candidate в сборщик не входят." },
      { kind: "p", text: "Память, NTDS, секреты, почта и пользовательские файлы в массовый профиль по умолчанию не включайте. Для плана через GPO или Ansible откройте Сбор и импорт → Инструкции. План кампании сам сборщик на компьютеры не устанавливает. Сначала один хост, затем небольшая группа." },
    ],
  },
  {
    id: "hunting-chain",
    group: "hunting",
    title: "Цепочка событий и заключение ИИ",
    summary: "Граф расследования строится только из загруженного архива.",
    blocks: [
      { kind: "p", text: "В расследовании откройте цепочку событий. Узлы — процессы, сетевые точки и автозапуск из этого архива. Стрелки — родительский процесс, связь с соединением или совпадение команды запуска. Выберите узел, чтобы увидеть исходные строки. Сетевой адрес сам по себе не называет соседний компьютер: для этого нужны журналы обеих сторон." },
      { kind: "p", text: "ИИ получает контекст, который сервер подготовил для выбранной компании и архива, а не все события всех компьютеров. В ответе разделяйте наблюдение и гипотезу, проверяйте source и номер строки. Команды из ответа сами не выполняйте. Выгрузки Markdown и PDF сохраняют текст заключения; пометка UNREVIEWED означает, что аналитик его ещё не подтвердил." },
    ],
  },
  {
    id: "mail",
    group: "admin",
    title: "Почта и уведомления",
    summary: "SMTP настраивает суперадминистратор. Успех соединения ещё не означает доставку.",
    blocks: [
      { kind: "p", text: "Диагностику выполняйте по этапам: DNS, TCP, TLS, аутентификация, разрешение отправителя и адрес получателя. Проверку сертификатов не отключайте ради подключения. После отправки смотрите ответ SMTP, очередь и сам ящик. Пароль почты не возвращается в браузер и не пишется в журнал." },
    ],
  },
  {
    id: "boundaries",
    group: "admin",
    title: "Границы платформы",
    summary: "Что система хранит и чего она не обещает.",
    blocks: [
      { kind: "list", items: [
        "Каталог сканирования и граф BloodHound разделены. Исправление в AD видно в путях атак после нового сбора SharpHound.",
        "BloodHound настроен по компаниям. Сейчас окно открывается для компании, у которой интеграция включена на сервере.",
        "Архивы Threat Hunting храните вместе с SHA-256 по правилам дела. Удаление истории может удалить архив, отчёт и решения аналитика.",
        "Резервная копия образа не заменяет копию каталогов data и reports и баз BloodHound.",
      ] },
    ],
  },
]

const enGroups: GuideGroup[] = [
  { id: "start", title: "Start" },
  { id: "scan", title: "AD scanning" },
  { id: "paths", title: "Attack paths" },
  { id: "hunting", title: "Threat Hunting" },
  { id: "admin", title: "Administration" },
]

const enArticles: GuideArticle[] = [
  {
    id: "start",
    group: "start",
    title: "How to use this guide",
    summary: "Use the contents on the left or search. Check explanations stay at the bottom of the page.",
    blocks: [
      { kind: "p", text: "The guide is organized by task. Search for BloodHound, LDAPS, ESC1, Kerberoast, or collector. The open section stays in the page address." },
      { kind: "note", text: "A BroSec directory scan does not fill Attack Paths. Attack paths appear only after a SharpHound ZIP is uploaded to BloodHound for the selected company." },
    ],
  },
  {
    id: "map",
    group: "start",
    title: "Company, roles, and the menu",
    summary: "Select the company in the header first. One company cannot see another company's data.",
    blocks: [
      { kind: "p", text: "A superadmin can switch companies. A company admin works in their own company. A viewer can read results but cannot start collection or open BloodHound." },
      { kind: "list", items: [
        "Overview, Directory, Incidents, Accounts, and Devices show the BroSec directory scan.",
        "Attack Paths opens the original BloodHound CE for the selected company.",
        "Scan starts the LDAP check. ThreatHunting collects from computers. Settings stores the directory connection.",
      ] },
    ],
  },
  {
    id: "ldap",
    group: "scan",
    title: "Connect to the domain",
    summary: "A directory read account is enough for the BroSec scan.",
    blocks: [
      { kind: "steps", items: [
        "In Settings, enter the DNS name of this company's domain controller.",
        "Use DOMAIN\\user or user@domain.",
        "Prefer LDAPS 636 when the controller has a certificate. Use LDAP 389 only on a trusted network.",
        "Open Scan and run the check during an agreed window.",
      ] },
      { kind: "note", text: "This account is not the BloodHound login. Attack-path collection is a separate SharpHound run." },
    ],
  },
  {
    id: "scan-read",
    group: "scan",
    title: "What the scan shows",
    summary: "The report describes the directory. It does not draw a path to Domain Admins.",
    blocks: [
      { kind: "p", text: "Accounts, devices, stale operating systems, LAPS coverage without reading the password, delegation indicators, certificate-template indicators, oversized groups, and domain-controller counters. Group member lists and DNS record contents stay out of the report. Open a finding card for the plain-language explanation. Absence of a finding does not prove that an attack path is impossible." },
    ],
  },
  {
    id: "paths-overview",
    group: "paths",
    title: "Attack Paths and BloodHound",
    summary: "The tab opens the original BloodHound CE. There is no second password.",
    blocks: [
      { kind: "list", items: [
        "Explore — search, pathfinding, and built-in Cypher queries.",
        "Quick Upload — import the SharpHound ZIP.",
        "Download Collectors — the SharpHound build that matches this server.",
        "Profile — BloodHound's own profile in its left menu, not the BroSec user menu.",
      ] },
      { kind: "note", text: "Everyone allowed to open the company tab shares one BloodHound service account. The graph is visible to that company only." },
    ],
  },
  {
    id: "paths-collect",
    group: "paths",
    title: "Collect the domain",
    summary: "SharpHound reads the directory and computers and writes one ZIP.",
    blocks: [
      { kind: "steps", items: [
        "Agree an audit window. Collection generates LDAP traffic and contacts domain computers.",
        "Select the company and open Attack Paths.",
        "In BloodHound's left menu, open Download Collectors and download Windows SharpHound.",
        "Copy it to a domain-joined computer that can reach the domain controller and the computers you need in the session sample.",
        "Extract it to its own folder and run the command below from PowerShell.",
        "Wait until the run finishes. Upload the ZIP it created. Do not unzip it first.",
      ] },
      { kind: "code", label: "Full collection for attack paths and AD CS", text: ".\\SharpHound.exe -c All --zipfilename \"Company\" --outputdirectory C:\\Audit\\BloodHound" },
      { kind: "p", text: "All includes objects, ACLs, sessions, local groups, trusts, and AD CS. DCOnly is faster and misses most of those paths. Sessions are a point-in-time sample; repeat the collection during working hours when you need administrator logons." },
    ],
  },
  {
    id: "paths-upload",
    group: "paths",
    title: "Upload the ZIP",
    summary: "Import it with Quick Upload and wait until the job finishes.",
    blocks: [
      { kind: "steps", items: [
        "Select the same company and open Attack Paths.",
        "Choose Quick Upload in the BloodHound menu.",
        "Drop the SharpHound ZIP. Prefer the complete ZIP over individual JSON files.",
        "Wait for the job to finish before trusting query results.",
        "In Explore, search for Domain Admins. An empty result means the import is unfinished or the ZIP is from another domain.",
      ] },
    ],
  },
  {
    id: "paths-queries",
    group: "paths",
    title: "Queries that show attack paths",
    summary: "These names match the built-in query menu on the CYPHER tab.",
    blocks: [
      { kind: "p", text: "Explore has three tabs. SEARCH finds an object. PATHFINDING draws a path from a start object to Domain Admins or another Tier Zero target. CYPHER lists the built-in queries; pick the name and run it. An empty result means the uploaded snapshot has no such objects, not that the domain is safe." },
      { kind: "queries", items: [
        { name: "Shortest paths to Domain Admins", why: "Shortest chains of rights and membership to Domain Admins." },
        { name: "Shortest paths to Tier Zero / High Value targets", why: "Shortest paths to every object BloodHound marks as critical." },
        { name: "Paths from Domain Users to Tier Zero / High Value targets", why: "Where a normal domain user already has a path to a critical object." },
        { name: "Principals with DCSync privileges", why: "Principals that can request password material from a domain controller." },
        { name: "Domain Admins logons to non-Domain Controllers", why: "Domain Admin sessions on ordinary computers." },
        { name: "Computers where Domain Users are local administrators", why: "Computers where every domain user is a local admin." },
        { name: "Workstations where Domain Users can RDP", why: "Workstations that accept RDP from Domain Users." },
        { name: "Servers where Domain Users can RDP", why: "Servers with the same RDP right." },
        { name: "Shortest paths to systems trusted for unconstrained delegation", why: "Paths to computers trusted for unconstrained delegation." },
        { name: "All Kerberoastable users", why: "Accounts with an SPN. Review privileged ones first." },
        { name: "AS-REP Roastable users (DontReqPreAuth)", why: "Accounts that do not require Kerberos pre-authentication." },
        { name: "Map domain trusts", why: "The trust map." },
      ] },
    ],
  },
  {
    id: "paths-adcs",
    group: "paths",
    title: "AD CS queries",
    summary: "These require an All collection and a certification authority in the snapshot.",
    blocks: [
      { kind: "queries", items: [
        { name: "PKI hierarchy", why: "Certification authorities and templates that were collected." },
        { name: "Enrollment rights on published ESC1 certificate templates", why: "Templates where the requester can supply another identity." },
        { name: "Enrollment rights on published ESC2 certificate templates", why: "Templates that can act for any identity." },
        { name: "Enrollment rights on published enrollment agent certificate templates", why: "Enrollment-agent templates." },
        { name: "Compromising permissions on ADCS nodes (ESC5)", why: "Rights that can change AD CS objects." },
        { name: "Enrollment rights on certificate templates published to Enterprise CA with User Specified SAN enabled (ESC6)", why: "The CA accepts a requester-supplied name." },
        { name: "CA Administrators and CA Managers (ESC7)", why: "People who manage certificate issuance." },
        { name: "Enrollment rights on certificate templates published to Enterprise CA with vulnerable HTTP(S) endpoint (ESC8)", why: "Web enrollment exposed to relay." },
        { name: "Enrollment rights on certificate templates published to Enterprise CA with vulnerable RPC endpoint (ESC11)", why: "RPC enrollment with the same class of risk." },
        { name: "Domain controllers with weak certificate binding enabled", why: "Controllers that bind certificates weakly." },
      ] },
    ],
  },
  {
    id: "paths-settings",
    group: "paths",
    title: "Vulnerable configuration queries",
    summary: "These settings are what an attacker uses to create or shorten a path.",
    blocks: [
      { kind: "queries", items: [
        { name: "Principals with DES-only Kerberos authentication", why: "Accounts limited to obsolete DES." },
        { name: "Principals with weak supported Kerberos encryption types", why: "Weak Kerberos encryption, including RC4." },
        { name: "Principals with passwords stored using reversible encryption", why: "Passwords stored so they can be recovered." },
        { name: "Users with passwords not rotated in over 1 year", why: "Passwords older than one year." },
        { name: "Computers with unsupported operating systems", why: "Systems without current security updates." },
        { name: "Computers not requiring inbound SMB signing", why: "SMB without required signing." },
        { name: "DCs vulnerable to NTLM relay to LDAP attacks", why: "Domain controllers exposed to NTLM relay toward LDAP." },
        { name: "All coerce and NTLM relay edges", why: "Edges where authentication can be coerced and relayed." },
        { name: "Cross-forest trusts with abusable configuration", why: "Cross-forest trusts with excess rights." },
        { name: "Domains where any user can join a computer to the domain", why: "Any user may join a computer to the domain." },
        { name: "Computers where Domain Users can read LAPS passwords", why: "Domain Users can read LAPS local administrator passwords." },
      ] },
    ],
  },
  {
    id: "paths-limits",
    group: "paths",
    title: "What the graph does not prove",
    summary: "An edge is a possible right at collection time, not evidence that it was used.",
    blocks: [
      { kind: "p", text: "Use Threat Hunting logs for evidence of an actual logon. Repeat SharpHound after a directory change; the old graph does not update itself. Keep path screenshots inside the audit team." },
    ],
  },
  {
    id: "hunting-navigation",
    group: "hunting",
    title: "Threat Hunting sections",
    summary: "Collection from computers, followed by an investigation of the archive.",
    blocks: [
      { kind: "p", text: "Security desk, Investigations, Analytics, and Collection. Create a profile, run it on one agreed host, check every finding's source and line number, then expand. No findings does not prove the host is safe." },
    ],
  },
  {
    id: "hunting-coverage",
    group: "hunting",
    title: "What the collector includes",
    summary: "A normalized process and network snapshot is not a full event history.",
    blocks: [
      { kind: "p", text: "Windows includes host, processes, connections, services, tasks, startup, and a bounded Security, PowerShell, and RDP log slice. Linux includes host, processes, connections, and a bounded cron, systemd, and SUID/SGID slice. Do not put memory, NTDS, secrets, mail, or user files in a default mass profile. A campaign plan does not install the collector by itself." },
    ],
  },
  {
    id: "hunting-chain",
    group: "hunting",
    title: "Event chain and AI",
    summary: "The investigation graph is limited to the uploaded archive.",
    blocks: [
      { kind: "p", text: "Nodes are processes, network endpoints, and persistence from that archive. A network address does not by itself identify the peer host. AI sees only the context prepared for the selected archive. UNREVIEWED means an analyst has not confirmed the text." },
    ],
  },
  {
    id: "mail",
    group: "admin",
    title: "Mail and notifications",
    summary: "A successful connection does not prove delivery.",
    blocks: [
      { kind: "p", text: "Check DNS, TCP, TLS, authentication, the sender, and the recipient. Do not disable certificate checks to force a connection. Confirm the SMTP response and the mailbox. The mail password is not returned to the browser." },
    ],
  },
  {
    id: "boundaries",
    group: "admin",
    title: "Platform boundaries",
    summary: "What the system stores and what it does not promise.",
    blocks: [
      { kind: "p", text: "The scan and the BloodHound graph are separate. BloodHound is enabled per company. Keep hunting archives with their SHA-256. An image backup does not replace data, reports, or the BloodHound databases." },
    ],
  },
]

export const GUIDE = { ru: { groups: ruGroups, articles: ruArticles }, en: { groups: enGroups, articles: enArticles } } as const
