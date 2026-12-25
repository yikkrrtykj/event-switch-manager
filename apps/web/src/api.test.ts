import { afterEach, describe, expect, it, vi } from 'vitest'

import { createEvent, getDevices, getHealth } from './api'

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('planning API client', () => {
  it('loads health from the local API', async () => {
    const health = { status: 'ok', database: 'ready', device_writes_enabled: false }
    const fetch = vi.fn().mockResolvedValue(Response.json(health))
    vi.stubGlobal('fetch', fetch)
    await expect(getHealth()).resolves.toEqual(health)
    expect(fetch).toHaveBeenCalledWith('/api/v1/health', undefined)
  })

  it('posts the selected management VLAN', async () => {
    const event = { name: 'Finals', management_vlan: 120 }
    const fetch = vi.fn().mockResolvedValue(Response.json({ ...event, id: 'test' }))
    vi.stubGlobal('fetch', fetch)
    await expect(createEvent(event)).resolves.toMatchObject(event)
    expect(fetch).toHaveBeenCalledWith('/api/v1/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(event),
    })
  })

  it('surfaces HTTP errors and scopes inventory to the selected event', async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(null, { status: 404 }))
    vi.stubGlobal('fetch', fetch)
    await expect(getDevices('missing')).rejects.toThrow('404')
    expect(fetch).toHaveBeenCalledWith('/api/v1/events/missing/devices', undefined)
  })

  it('forwards AbortSignal to fetch only when provided', async () => {
    const controller = new AbortController()
    const fetch = vi.fn()
      .mockResolvedValueOnce(Response.json({ status: 'ok', database: 'ready', device_writes_enabled: false }))
      .mockResolvedValueOnce(Response.json([]))
    vi.stubGlobal('fetch', fetch)
    await getHealth(controller.signal)
    await getDevices('evt-1', controller.signal)
    expect(fetch).toHaveBeenNthCalledWith(1, '/api/v1/health', { signal: controller.signal })
    expect(fetch).toHaveBeenNthCalledWith(2, '/api/v1/events/evt-1/devices', { signal: controller.signal })
  })
})
