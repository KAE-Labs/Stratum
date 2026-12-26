import { AppShell } from '../components/layout/AppShell'
import { LogViewer } from '../components/logs/LogViewer'
import { useCan } from '../lib/roles'

export default function Logs() {
  const { isOperator } = useCan()
  return (
    <AppShell>
      <div className="flex flex-col flex-1 min-h-0 h-full w-full">
        {isOperator ? (
          <LogViewer />
        ) : (
          <p className="p-6 text-sm" style={{ color: 'var(--text-muted)' }}>
            Viewing container logs requires the operator role.
          </p>
        )}
      </div>
    </AppShell>
  )
}
