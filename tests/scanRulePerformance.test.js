// 스캔 규칙·마스킹이 악성 입력에서도 줄 길이에 비례하는 시간 안에 끝나는지 잰다.
// 심사 대상 코드는 신뢰할 수 없는 입력이다 — 제출물 한 줄로 심사자 브라우저가 멈추면 안 된다.
import { describe, expect, it } from 'vitest'
import rules from '../src/data/securityRules.js'
import { scanFiles } from '../src/lib/scanner.js'
import { redactSecrets, withheldReason } from '../src/lib/redact.js'

// 규칙이 '시작은 했는데 끝을 못 찾는' 상황을 만드는 조각들. 조각을 줄 하나에 반복해 넣는다.
const FRAGMENTS = [
  'a.', '.innerHTML=', 'insertAdjacentHTML(', "insertAdjacentHTML('x',", '.outerHTML=', 'postMessage(',
  'target="_blank" ', 'rel="', 'console.log(', 'eyJ', 'sk-', 'sk-proj-', 'VITE_', 'A_', '<', ':<', ':[',
  'x://a:', "localStorage.setItem('", "prompt('", '" SELECT ', 'password ', 'password=" ', "'a'", '"a" ',
  'allow ', ' ', 'a', '1', '_', '-', "'", '"', '`', '=', '+', '$', '0123456-', 'apiKey: "AIza',
]

const LINE_LENGTH = 200_000
// 제곱 시간인 규칙은 이 길이에서 수십 초가 걸린다 (고치기 전 실측: 2만 자에 0.5초, 길이 2배마다 4배).
const TIME_BUDGET_MS = 2_000

function elapsedMs(run) {
  const started = Date.now()
  run()
  return Date.now() - started
}

describe('스캔 규칙 성능 — 악성 한 줄', () => {
  it.each(FRAGMENTS)('조각 %j 를 반복한 20만 자 한 줄을 제한 시간 안에 스캔한다', (fragment) => {
    const line = fragment.repeat(Math.ceil(LINE_LENGTH / fragment.length))
    const files = [{ path: 'src/app.js', name: 'app.js', text: line }]
    expect(elapsedMs(() => scanFiles(files))).toBeLessThan(TIME_BUDGET_MS)
  })

  it.each(FRAGMENTS)('조각 %j 를 반복한 파일을 제한 시간 안에 마스킹한다', (fragment) => {
    const text = fragment.repeat(Math.ceil(LINE_LENGTH / fragment.length))
    expect(elapsedMs(() => redactSecrets(text))).toBeLessThan(TIME_BUDGET_MS)
  })

  it('빈 줄이 아주 많은 파일도 제한 시간 안에 마스킹한다', () => {
    expect(elapsedMs(() => redactSecrets('\n'.repeat(LINE_LENGTH)))).toBeLessThan(TIME_BUDGET_MS)
    expect(elapsedMs(() => redactSecrets(' \n'.repeat(LINE_LENGTH / 2)))).toBeLessThan(TIME_BUDGET_MS)
  })

  it("'@' 없는 긴 영숫자 덩어리가 든 데이터 파일의 전송 보류 판정이 멈추지 않는다", () => {
    for (const blob of ['a'.repeat(LINE_LENGTH), 'a.b-'.repeat(LINE_LENGTH / 4), 'a@'.repeat(LINE_LENGTH / 2)]) {
      const file = { path: 'data/blob.txt', name: 'blob.txt', text: blob }
      expect(elapsedMs(() => withheldReason(file))).toBeLessThan(TIME_BUDGET_MS)
    }
  })

  it('모든 규칙이 검사 대상이다 (규칙을 추가하면 이 파일의 조각 목록도 살핀다)', () => {
    expect(rules.length).toBeGreaterThan(40)
  })
})

describe('길이 제한을 넣은 뒤에도 원래 잡던 것을 잡는다', () => {
  const hit = (id, line, path = 'src/app.js') => {
    const { findings } = scanFiles([{ path, name: path.split('/').pop(), text: line }])
    return findings.some((f) => f.rule.id === id)
  }

  it('비밀값·접속 문자열', () => {
    const header = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'
    const payload = 'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ'
    expect(hit('jwt-hardcoded', `const t = "${header}.${payload}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"`)).toBe(true)
    expect(hit('openai-key', `const k = "sk-${'a'.repeat(20)}T3BlbkFJ${'b'.repeat(20)}"`)).toBe(true)
    expect(hit('connection-string-credentials', 'const url = "postgres://admin:s3cretPw@db.school.kr:5432/app"')).toBe(true)
    expect(hit('connection-string-credentials', 'DATABASE_URL=postgres://user:<password>@host/db')).toBe(false)
    expect(hit('env-secret-assignment', 'ADMIN_PASSWORD=hunter2hunter2', '.env')).toBe(true)
    expect(hit('env-secret-assignment', 'ADMIN_PASSWORD=<your-password>', '.env')).toBe(false)
    expect(hit('vite-env-secret', 'const k = import.meta.env.VITE_SUPABASE_SERVICE_ROLE')).toBe(true)
  })

  it('이메일이 여러 건 든 데이터 파일은 여전히 전송을 보류한다', () => {
    const text = Array.from({ length: 6 }, (_, i) => `student${i}@school.example`).join('\n')
    expect(withheldReason({ path: 'notes.txt', name: 'notes.txt', text })).toMatch(/6건/)
  })
})
