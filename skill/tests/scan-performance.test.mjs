// 스캐너가 어떤 프로젝트를 만나도 파일 크기에 비례하는 시간 안에 끝나는지 잰다.
//
// 스캔 대상은 교사가 AI 로 만든 프로젝트 폴더라서 내용을 가릴 수 없다 — 내보내기 도구가 만든
// 한 줄짜리 JSON, INSERT 가 수천 줄인 seed.sql, 번들 파일이 그대로 들어온다. 고치기 전에는
// 학생 100명이 한 줄에 든 6KB JSON 하나에 17초가 걸렸고(줄 길이의 세제곱), 교사에게는
// 스킬이 멈춘 것으로 보였다.
//
// 시간 제한은 느린 CI 를 감안해 넉넉히 잡았다. 선형이면 수 ms~수십 ms, 제곱·세제곱이면 수십 초 이상이다.
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { describe, it, expect, afterAll } from 'vitest'
import { rules, projectRules } from '../edusafe/rules/scan-rules.mjs'
import { maskSecrets, maskLine, scanProject, totalHits, MAX_HITS_PER_RULE_FILE } from '../edusafe/scripts/scan.mjs'

const elapsedMs = (run) => {
  const started = performance.now()
  run()
  return performance.now() - started
}

// 스캐너가 한 줄에 규칙 하나를 적용하는 방식 그대로 (scan.mjs 의 안쪽 반복문).
function matchesOf(rule, line) {
  if (rule.excludeLine && rule.excludeLine.test(line)) return []
  const re = new RegExp(rule.pattern.source, rule.pattern.flags)
  const found = []
  let m
  while ((m = re.exec(line)) !== null) {
    if (m[0] === '') { re.lastIndex += 1; continue }
    found.push(m)
    if (!re.global) break
  }
  return found
}

const ruleById = (id) => {
  const rule = rules.find((r) => r.id === id)
  if (!rule) throw new Error(`규칙이 없습니다: ${id}`)
  return rule
}
const hitCount = (id, line) => matchesOf(ruleById(id), line).length

const temporaryRoots = []
function makeProject(files) {
  const root = mkdtempSync(join(tmpdir(), 'edusafe-perf-'))
  temporaryRoots.push(root)
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, content)
  }
  return root
}
afterAll(() => {
  for (const root of temporaryRoots) rmSync(root, { recursive: true, force: true })
})

// ── 1. 규칙·마스킹 — 악성 한 줄 ───────────────────────────────────────────
// 규칙이 '시작은 했는데 끝을 못 찾는' 상황을 만드는 조각들. 조각 하나를 줄 하나에 반복해 넣는다.
const FRAGMENTS = [
  'a.', '.innerHTML=', '.innerHTML=a+', '.innerHTML =a', 'prompt(', 'console.log(', 'console.log (x, ', 'alert(',
  '<a ', '<a target="_blank" ', '<a target="_blank" rel="', 'rel="', 'rel="a ', 'target ', 'target=',
  '//', '// a', '#', '# ', '/*', 'sk-', 'sk-proj-', 'a', '1', '_', '-', ' ', "'", '"', '`', '=', '+', '+ ', '$',
  ',', ', ', '"a",', 'name,', '이름,', ',이름', '\t', '\r', ',\r', "localStorage.setItem('", '" SELECT ',
  "' SELECT a", 'password ', 'password   ', 'password=', "password='", 'pw==', 'pw=="', 'pw ', 'allow read,',
  'allow a, ', 'service_role', 'service_role ', 'VITE_', 'VITE_A_', 'NEXT_PUBLIC_', 'NEXT_PUBLIC_A', 'ghp_',
  'AIza', 'eyJ', 'ey', '12345678:AA', '123456-', '123456 ', 'G-', 'using (', 'with check(', 'set', 'eval ',
  'new ', 'href=', 'src =', 'token', 'key', 'user', '학생 ', 'x: ', '-----BEGIN ', 'postgres://a:', 'a@', '://',
  ':', '@', 'VITE_SECRET=', 'VITE_SECRET = "a" ',
]

// 짧은 줄부터 잰다 — 규칙이 다시 느려졌을 때 20만 자에서 몇 시간씩 매달리지 않고 앞 단계에서 멈춘다.
const LADDER = [
  { length: 2_000, budgetMs: 200 },
  { length: 20_000, budgetMs: 600 },
  { length: 200_000, budgetMs: 2_000 },
]

describe('규칙·마스킹 성능 — 조각을 반복한 한 줄', () => {
  it.each(FRAGMENTS)('조각 %j — 패턴 규칙 44개와 마스킹이 제한 시간 안에 끝난다', (fragment) => {
    for (const { length, budgetMs } of LADDER) {
      const line = fragment.repeat(Math.ceil(length / fragment.length))
      const ms = elapsedMs(() => {
        for (const rule of rules) matchesOf(rule, line)
        maskSecrets(line)
      })
      expect(ms, `${length}자 한 줄에 ${ms.toFixed(0)}ms`).toBeLessThan(budgetMs)
    }
  })

  it('패턴 규칙이 44개다 (규칙을 추가하면 이 파일의 조각 목록도 살핀다)', () => {
    expect(rules).toHaveLength(44)
    expect(projectRules).toHaveLength(4)
  })
})

// ── 2. 스캐너 전체 — 실제로 생기는 파일 모양 ─────────────────────────────
const studentRecords = (count) => '[' + Array.from({ length: count }, (_, i) => {
  const rrn = `${String(100000 + ((i * 7) % 899999))}-3${String(1000000 + i).slice(1)}`
  return `{"name":"학생${i}","rrn":"${rrn}","phone":"010-0000-${String(1000 + (i % 9000))}"}`
}).join(',') + ']\n'

const seedSql = (inserts) => [
  'create table public.students (id int, label text);',
  'alter table public.students enable row level security;',
  ...Array.from({ length: inserts }, (_, i) => `insert into public.students (id, label) values (${i}, 'row ${i}');`),
].join('\n') + '\n'

describe('스캐너 전체 성능', () => {
  it('학생 기록이 한 줄에 든 JSON — hit 수천 건이어도 제한 시간 안에 끝난다', () => {
    // 고치기 전: 100건(6KB)에 17초. 작은 것부터 재서 다시 느려지면 여기서 바로 멈춘다.
    for (const [count, budgetMs] of [[30, 500], [300, 1_000], [5_000, 2_000]]) {
      const root = makeProject({ 'data/students.json': studentRecords(count) })
      let result
      const ms = elapsedMs(() => { result = scanProject(root) })
      expect(ms, `${count}건에 ${ms.toFixed(0)}ms`).toBeLessThan(budgetMs)
      // 인용은 상한까지만, 건수는 전부 (REQ-9.10)
      expect(result.hits.filter((h) => h.rule === 'rrn-data')).toHaveLength(Math.min(count, MAX_HITS_PER_RULE_FILE))
      expect(result.hits_truncated).toContainEqual({
        rule: 'rrn-data', file: 'data/students.json', total: count, kept: MAX_HITS_PER_RULE_FILE, documentation: false,
      })
      expect(totalHits(result)).toBeGreaterThanOrEqual(count)
    }
  })

  it('INSERT 가 수만 줄인 seed.sql — 문장 수에 비례하는 시간 안에 끝난다', () => {
    // 고치기 전: 16,000문장(1MB)에 2.2초, 문장 수가 두 배면 네 배.
    const root = makeProject({
      'package.json': JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0' } }),
      'supabase/seed.sql': seedSql(30_000),
    })
    let result
    const ms = elapsedMs(() => { result = scanProject(root) })
    expect(ms, `${ms.toFixed(0)}ms`).toBeLessThan(2_000)
    expect(result.rules_run).toContain('supabase-rls-missing')
    expect(result.hits.filter((h) => h.rule === 'supabase-rls-missing')).toEqual([])
  })

  it('세미콜론·빈 줄만 잔뜩 든 파일도 멈추지 않는다', () => {
    const root = makeProject({
      'package.json': JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0' } }),
      'supabase/a.sql': ';'.repeat(200_000),
      'supabase/b.sql': ';\n'.repeat(100_000),
      'src/blank.js': '\n'.repeat(200_000),
    })
    expect(elapsedMs(() => scanProject(root))).toBeLessThan(3_000)
  })
})

// ── 3. 인용(snippet) — 줄을 한 번만 가려도 결과가 같다 ────────────────────
describe('긴 줄의 snippet', () => {
  const count = 400
  const root = makeProject({ 'data/students.json': studentRecords(count) })
  const hits = scanProject(root).hits.filter((h) => h.rule === 'rrn-data')

  it('hit 마다 자기 위치 주변 200자를 인용한다', () => {
    expect(hits).toHaveLength(MAX_HITS_PER_RULE_FILE)
    hits.forEach((hit, i) => {
      expect(hit.snippet.length).toBeLessThanOrEqual(200)
      // 창은 hit 앞 40자에서 시작한다 — 같은 기록의 이름이 그 안에 있다
      expect(hit.snippet, `hit ${i}`).toContain(`"학생${i}"`)
    })
  })

  it('어떤 snippet 에도 주민등록번호 원문이 남지 않는다 (REQ-9.5)', () => {
    for (const hit of hits) expect(hit.snippet).not.toMatch(/\d{6}-\d{7}/)
  })

  it('maskLine 의 가린 문장은 maskSecrets 와 같다', () => {
    for (const text of [studentRecords(20), 'const a = 1', 'VITE_API_SECRET = "sk-live-abcdef" // 비밀번호: hunter2', '']) {
      expect(maskLine(text).masked).toBe(maskSecrets(text))
    }
  })
})

// ── 4. 고친 규칙이 원래 잡던 것을 그대로 잡는다 ──────────────────────────
describe('선형 시간으로 바꾼 규칙의 판정', () => {
  const a20 = 'a'.repeat(20)
  const b20 = 'b'.repeat(20)

  it.each([
    ['admin-data-columns', '이름,학번,연락처', true],
    ['admin-data-columns', '"name"\t"student_id"\t"phone"', true],
    ['admin-data-columns', '이름 , 학년 , 반 , 번호 , 전화번호', true],
    ['admin-data-columns', 'name \t student number \t mobile', true],
    ['admin-data-columns', 'no,이름;학번;휴대폰', true],
    ['admin-data-columns', '이름,학번', false],
    ['admin-data-columns', '이름표,학번호,연락처럼', false],
    ['comment-secret', '// 비밀번호: hunter2', true],
    ['comment-secret', 'const a = 1 # token = abc', true],
    ['comment-secret', '/* api key: zzz */', true],
    ['comment-secret', '// see http://a.example # password: x', true],
    ['comment-secret', 'password = x', false],
    ['comment-secret', '// 비밀번호는 따로 전달합니다', false],
    ['openai-key', `const k = "sk-${a20}T3BlbkFJ${b20}"`, true],
    ['openai-key', `sk-proj-${'a'.repeat(80)}T3BlbkFJ${'b'.repeat(80)}`, true],
    ['openai-key', `sk-proj-${'a'.repeat(40)}`, true],
    ['openai-key', 'sk-short', false],
    ['target-blank', '<a href="x" target="_blank">', true],
    ['target-blank', '<a target="_blank" rel="noopener noreferrer" href="x">', false],
    ['target-blank', "<a rel='nofollow noreferrer' href=\"x\" target='_blank'>", false],
    ['target-blank', '<a href="a" target="_blank" rel="noopener">x</a><a href="b" target="_blank">y</a>', true],
    ['target-blank', '<a href="a">x</a>', false],
    ['vite-env-secret', 'VITE_SUPABASE_SERVICE_ROLE_KEY=abc', true],
    ['vite-env-secret', 'const t = import.meta.env.VITE_API_TOKEN', true],
    ['vite-env-secret', 'VITE_APP_TITLE=교실', false],
    ['nextpublic-secret', 'NEXT_PUBLIC_AI_TOKEN=abc', true],
    ['nextpublic-secret', 'NEXT_PUBLIC_SITE_URL=https://a.example', false],
    ['console-sensitive', 'console.log(user)', true],
    ['console-sensitive', 'console.log("a", data.password)', true],
    ['console-sensitive', 'console.log(a, console.log(token))', true],
    ['console-sensitive', 'console.log("done")', false],
    ['console-sensitive', 'console.log("a"); const password = 1', false],
    ['alert-debug', 'alert(JSON.stringify(data))', true],
    ['alert-debug', 'alert("저장했습니다")', false],
    ['client-side-gate', 'const pw = prompt("비밀번호를 입력하세요")', true],
    ['client-side-gate', "if (password === '1234') open()", true],
    ['client-side-gate', 'prompt("이름을 입력하세요")', false],
    ['innerhtml-dynamic', "el.innerHTML = '<b>' + name", true],
    ['innerhtml-dynamic', 'el.innerHTML = `<p>${msg}</p>`', true],
    ['innerhtml-dynamic', 'el.innerHTML = html', true],
    ['innerhtml-dynamic', 'a.innerHTML = b.innerHTML = c + d', true],
    ['innerhtml-dynamic', "el.innerHTML = '<b>고정</b>'", false],
    ['innerhtml-dynamic', 'el.innerHTML = DOMPurify.sanitize(a + b)', false],
    ['supabase-service-role', 'SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiJ9', true],
    ['supabase-service-role', 'service_role: "eyJabcdefghij"', true],
    ['supabase-service-role', 'const role = "service_role"', false],
  ])('%s — %j → %s', (id, line, expected) => {
    expect(hitCount(id, line) > 0).toBe(expected)
  })

  it('주석이 여러 개인 줄은 비밀값이 든 주석마다 따로 잡고, 둘 다 가린다', () => {
    const line = 'run() // password: alpha1 /* token: beta22 */'
    expect(hitCount('comment-secret', line)).toBe(2)
    const masked = maskSecrets(line)
    expect(masked).not.toContain('alpha1')
    expect(masked).not.toContain('beta22')
  })

  it('길이 제한은 실제 이름·키 길이보다 충분히 크다', () => {
    expect(hitCount('vite-env-secret', `VITE_${'A_'.repeat(35)}SECRET`)).toBe(1)
    expect(hitCount('nextpublic-secret', `NEXT_PUBLIC_${'A_'.repeat(35)}TOKEN`)).toBe(1)
    expect(hitCount('supabase-service-role', `service_role_${'x'.repeat(60)} = "eyJabcdefghij"`)).toBe(1)
    expect(hitCount('openai-key', `sk-svcacct-${'a'.repeat(180)}T3BlbkFJ${b20}`)).toBe(1)
  })
})

// ── 5. supabase-rls-missing — 줄 번호와 주석 처리 ────────────────────────
describe('supabase-rls-missing', () => {
  const check = (text) => projectRules.find((r) => r.id === 'supabase-rls-missing').check([{ path: 'supabase/schema.sql', text }])

  const LINES = [
    '-- 학생 테이블',
    'create table students (id uuid primary key);',
    '',
    '-- create table old_students (id uuid primary key);',
    'create table safe_table (id uuid primary key);',
    'alter table safe_table',
    '  enable row level security;',
    '',
    '',
    'create table grades (id uuid primary key);',
  ]

  it('줄 번호를 이어 세어도 예전과 같은 줄을 가리킨다', () => {
    expect(check(LINES.join('\n')).map((f) => [f.line, f.snippet.split(' ')[0]])).toEqual([[2, 'students'], [10, 'grades']])
  })

  it('CRLF 파일에서도 주석 처리한 create table 을 테이블로 세지 않는다', () => {
    // 고치기 전: 줄 끝에 \r 이 남아 /--.*$/ 가 맞지 않았고, old_students 가 critical 로 보고됐다.
    expect(check(LINES.join('\r\n')).map((f) => [f.line, f.snippet.split(' ')[0]])).toEqual([[2, 'students'], [10, 'grades']])
  })
})
