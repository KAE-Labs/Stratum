import { vi, beforeEach, afterEach, describe, it, expect } from 'vitest'
import { fetchWithStepUp } from './api'
import { runChunkedUpload } from './upload'
import { useStepUpStore } from '../store/stepup'

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

const originalStore = useStepUpStore.getState()
const fetchMock = vi.fn()

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  vi.unstubAllGlobals()
  useStepUpStore.setState(originalStore, true)
})

describe('fetchWithStepUp', () => {
  it('retries once with fresh options after a successful challenge', async () => {
    useStepUpStore.setState({ prompt: vi.fn().mockResolvedValue(undefined) })
    fetchMock.mockResolvedValueOnce(json(428, { error: '2fa_required' })).mockResolvedValueOnce(json(200, {}))
    const makeInit = vi.fn(() => ({ method: 'POST' }))

    expect((await fetchWithStepUp('/api/x', makeInit)).status).toBe(200)
    expect(makeInit).toHaveBeenCalledTimes(2)
  })

  it('does not retry when the user cancels the challenge', async () => {
    useStepUpStore.setState({ prompt: vi.fn().mockRejectedValue(new Error('cancelled')) })
    fetchMock.mockResolvedValue(json(428, { error: '2fa_required' }))

    await expect(fetchWithStepUp('/api/x', () => ({}))).rejects.toThrow('cancelled')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('shows the enrollment prompt and returns the 428 with a readable body', async () => {
    const promptEnroll = vi.fn().mockRejectedValue(new Error('enroll'))
    useStepUpStore.setState({ promptEnroll })
    fetchMock.mockResolvedValue(json(428, { error: 'totp_enrollment_required' }))

    const res = await fetchWithStepUp('/api/x', () => ({}))
    expect(promptEnroll).toHaveBeenCalledTimes(1)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(await res.json()).toEqual({ error: 'totp_enrollment_required' })
  })
})

describe('runChunkedUpload', () => {
  it('sends no file data when step-up is refused', async () => {
    useStepUpStore.setState({ prompt: vi.fn().mockRejectedValue(new Error('cancelled')) })
    fetchMock.mockResolvedValue(json(428, { error: '2fa_required' }))

    await expect(
      runChunkedUpload({
        nodeId: 'n',
        targetPath: '/srv/x',
        file: new File(['data'], 'x'),
        signal: new AbortController().signal,
        onProgress: vi.fn(),
      }),
    ).rejects.toThrow()
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual(['/api/stepup/preflight'])
  })
})
