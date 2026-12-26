export interface Health {
  status: 'ok'
  database: 'ready'
  device_writes_enabled: boolean
}

export interface EventRecord {
  id: string
  name: string
  management_vlan: number
}

export type EventInput = Omit<EventRecord, 'id'>

export interface DeviceRecord {
  id: string
  event_id: string
  hostname: string
  family: string
  role: 'core' | 'access' | 'external-distribution'
  model: string | null
  location: string | null
  management_ip: string | null
}

export class ApiError extends Error {
  constructor(readonly status: number, readonly detail: unknown) {
    super('Request failed (HTTP ' + status + ').')
  }
}

export const json = (body: unknown): RequestInit => ({
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
})

export async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch('/api/v1' + path, options)
  if (!response.ok) {
    const body = await response.json().catch(() => null) as { detail?: unknown } | null
    throw new ApiError(response.status, body?.detail)
  }
  return (await response.json()) as T
}

const signalOptions = (signal?: AbortSignal): RequestInit | undefined =>
  signal ? { signal } : undefined

export const getHealth = (signal?: AbortSignal) => request<Health>('/health', signalOptions(signal))
export const getEvents = (signal?: AbortSignal) => request<EventRecord[]>('/events', signalOptions(signal))
export const getDevices = (eventId: string, signal?: AbortSignal) =>
  request<DeviceRecord[]>('/events/' + encodeURIComponent(eventId) + '/devices', signalOptions(signal))

export const createEvent = (input: EventInput) =>
  request<EventRecord>('/events', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  })
