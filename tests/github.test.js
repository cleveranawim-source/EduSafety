import { describe, it, expect } from 'vitest'
import { parseGithubUrl } from '../src/lib/github.js'

describe('GitHub 주소 파싱 (T5)', () => {
  it('전체 주소·브랜치·축약형을 파싱한다', () => {
    expect(parseGithubUrl('https://github.com/user/repo')).toEqual({ owner: 'user', repo: 'repo', branch: null })
    expect(parseGithubUrl('https://github.com/user/repo/tree/dev')).toEqual({ owner: 'user', repo: 'repo', branch: 'dev' })
    expect(parseGithubUrl('user/repo.git')).toEqual({ owner: 'user', repo: 'repo', branch: null })
  })

  it('슬래시가 든 브랜치명은 자르지 않는다 (로드 시 브랜치 목록에 대조)', () => {
    expect(parseGithubUrl('https://github.com/user/repo/tree/feature/new-ui').branch).toBe('feature/new-ui')
    expect(parseGithubUrl('https://github.com/user/repo/tree/release/v1.2/').branch).toBe('release/v1.2')
  })

  it('이상한 입력은 null', () => {
    expect(parseGithubUrl('')).toBeNull()
    expect(parseGithubUrl('https://example.com/x')).toBeNull()
  })

  it('주소에 숨긴 경로 조각으로 다른 저장소를 가리키지 못한다', () => {
    // %2F 를 풀면 'repo/../../victim/other' — API 경로에 끼워 넣으면 화면의 주소와 다른 저장소를 부른다.
    expect(parseGithubUrl('https://github.com/user/repo%2F..%2F..%2Fvictim%2Fother')).toBeNull()
    expect(parseGithubUrl('https://github.com/user%2Fx/repo')).toBeNull()
    expect(parseGithubUrl('https://github.com/user/..')).toBeNull()
    expect(parseGithubUrl('https://github.com/user/repo%3Fref=x')).toBeNull()
    expect(parseGithubUrl('https://github.com/-user/repo')).toBeNull()
    expect(parseGithubUrl(`https://github.com/${'a'.repeat(40)}/repo`)).toBeNull()
  })

  it('깨진 % 표기는 오류를 던지지 않고 null', () => {
    expect(parseGithubUrl('https://github.com/user/repo%')).toBeNull()
    expect(parseGithubUrl('https://github.com/user/repo/tree/dev%E0%A4%A')).toBeNull()
  })

  it('정상 주소의 여러 모양을 그대로 받는다', () => {
    expect(parseGithubUrl('github.com/My-Org/my.repo_1')).toEqual({ owner: 'My-Org', repo: 'my.repo_1', branch: null })
    expect(parseGithubUrl('https://github.com/user/repo.git/tree/dev')).toEqual({ owner: 'user', repo: 'repo', branch: 'dev' })
    expect(parseGithubUrl('https://github.com/user/repo/tree/feat%2Fx').branch).toBe('feat/x')
    expect(parseGithubUrl('https://github.com/user/repo/blob/main/a.js')).toEqual({ owner: 'user', repo: 'repo', branch: null })
    expect(parseGithubUrl('https://www.github.com/user/repo?tab=readme#top')).toEqual({ owner: 'user', repo: 'repo', branch: null })
  })
})
