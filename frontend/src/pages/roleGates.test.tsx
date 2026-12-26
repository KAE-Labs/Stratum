import { render, screen } from '@testing-library/react'
import { vi, beforeEach, describe, it, expect } from 'vitest'
import type { ReactNode } from 'react'
import Logs from './Logs'
import Uptime from './Uptime'

const can = vi.hoisted(() => ({ isOperator: false, isAdmin: false }))
vi.mock('../lib/roles', () => ({ useCan: () => can }))
vi.mock('../components/layout/AppShell', () => ({
  AppShell: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}))
vi.mock('../components/logs/LogViewer', () => ({ LogViewer: () => <div>log viewer</div> }))
vi.mock('../lib/api/uptime', async (importOriginal) => {
  const mutation = () => ({ mutate: vi.fn(), isPending: false })
  return {
    ...(await importOriginal<object>()),
    useUptimeMonitors: () => ({ data: { monitors: [] }, isLoading: false, isError: false }),
    useCreateUptimeMonitor: mutation,
    useUpdateUptimeMonitor: mutation,
    useDeleteUptimeMonitor: mutation,
  }
})

beforeEach(() => {
  can.isOperator = false
})

describe('operator-only pages', () => {
  it('shows viewers a message instead of the log viewer', () => {
    render(<Logs />)
    expect(screen.queryByText('log viewer')).toBeNull()
    expect(screen.getByText(/requires the operator role/i)).toBeTruthy()
  })

  it('shows operators the log viewer', () => {
    can.isOperator = true
    render(<Logs />)
    expect(screen.getByText('log viewer')).toBeTruthy()
  })

  it('hides Add monitor from viewers only', () => {
    const { unmount } = render(<Uptime />)
    expect(screen.queryByRole('button', { name: /add monitor/i })).toBeNull()
    unmount()
    can.isOperator = true
    render(<Uptime />)
    expect(screen.getByRole('button', { name: /add monitor/i })).toBeTruthy()
  })
})
