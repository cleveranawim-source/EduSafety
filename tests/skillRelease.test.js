// 스킬 탭에서 내려받는 배포본(public/download/)이 지금의 스킬 소스와 같은 것인지 확인한다.
//
// 스킬을 고친 뒤에는 zip 을 다시 만들어 public/download/ 에 복사하고 SkillPage 의 버전·해시·크기를
// 손으로 맞춰야 한다. 하나라도 빠뜨리면 교사는 화면의 지문과 다른 파일을 받거나, 고치기 전
// 규칙으로 점검하게 된다 — 그 어긋남을 여기서 잡는다.
//
//   npm --prefix skill run build:zip
//   cp skill/dist/edusafe-v<버전>.zip public/download/edusafe.zip
//   cp skill/dist/manifest.json public/download/manifest.json
//   public/download/edusafe.sha256 · src/components/SkillPage.jsx 의 값 갱신
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'
import { buildRelease } from '../skill/scripts/build-zip.mjs'

const published = (name) => readFileSync(join('public/download', name))
const zip = published('edusafe.zip')
const zipSha = createHash('sha256').update(zip).digest('hex')
const manifest = JSON.parse(published('manifest.json').toString('utf8'))
const page = readFileSync('src/components/SkillPage.jsx', 'utf8')
const pageConstant = (name) => {
  const match = new RegExp(`^const ${name} = '([^']+)'`, 'm').exec(page)
  if (!match) throw new Error(`SkillPage.jsx 에 ${name} 상수가 없습니다`)
  return match[1]
}

// 지금 소스로 다시 만든 배포본 (임시 폴더에 — skill/dist 는 건드리지 않는다)
const outDir = mkdtempSync(join(tmpdir(), 'edusafe-release-check-'))
const rebuilt = buildRelease({ outDir })
afterAll(() => rmSync(outDir, { recursive: true, force: true }))

describe('게시된 스킬 배포본', () => {
  it('manifest 가 지금의 스킬 소스로 만든 것과 같다 (파일별 해시·지문·버전)', () => {
    expect(manifest).toEqual(rebuilt.manifest)
  })

  it('.sha256 파일이 게시된 zip 의 실제 해시를 담고 있다', () => {
    expect(published('edusafe.sha256').toString('utf8')).toBe(`${zipSha}  edusafe.zip\n`)
  })

  it('zip 안의 파일이 manifest 의 목록과 같다', () => {
    // 중앙 디렉터리의 파일 이름만 읽는다 (서명 PK\x01\x02, 이름 길이는 28번째 바이트부터 2바이트)
    const names = []
    for (let at = zip.indexOf('PK\u0001\u0002', 0, 'latin1'); at !== -1; at = zip.indexOf('PK\u0001\u0002', at + 46, 'latin1')) {
      names.push(zip.toString('utf8', at + 46, at + 46 + zip.readUInt16LE(at + 28)))
    }
    expect(names).toEqual(manifest.files.map((file) => file.path))
  })

  it('스킬 탭이 보여 주는 버전·해시·지문·크기가 게시된 파일과 같다', () => {
    expect(pageConstant('VERSION')).toBe(manifest.edusafe_version)
    expect(pageConstant('ZIP_SHA256')).toBe(zipSha)
    expect(pageConstant('SKILL_DIGEST')).toBe(manifest.skill_digest)
    expect(pageConstant('ZIP_SIZE')).toBe(`${Math.round(zip.length / 1024)}KB`)
  })
})
