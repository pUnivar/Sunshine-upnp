import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../../src_assets/common/assets/web/Navbar.vue', () => ({
  default: { template: '<div />' },
}))

import Config from '../../src_assets/common/assets/web/Config.vue'
import configTabs from '../../src_assets/common/assets/web/configs/config_tabs.json'
import Network from '../../src_assets/common/assets/web/configs/tabs/Network.vue'

const adapters = [
  { id: 'ethernet-id', name: 'Ethernet', ipv4: ['192.0.2.10'], description: 'LAN controller', eligible: true },
  { id: 'wifi-id', name: 'Wi-Fi', ipv4: ['192.0.2.11'], description: 'Wireless controller', eligible: true },
  { id: 'offline-id', name: 'Offline', ipv4: [], description: 'Disconnected controller', eligible: false },
]

/** Mount the network settings with translated labels and the real adapter controls. */
function mountNetwork(config) {
  return mount(Network, {
    props: { platform: 'windows', config },
    global: { mocks: { $t: key => key }, stubs: { Checkbox: true } },
  })
}

describe('UPnP adapter settings after the SPA migration', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ adapters }),
    }))
  })

  afterEach(() => vi.unstubAllGlobals())

  it('enumerates every adapter and preserves manual selectors while selecting multiple adapters', async () => {
    const config = { upnp: true, upnp_adapters: 'manual-id', upnp_adapter_blacklist: '' }
    const wrapper = mountNetwork(config)
    await flushPromises()

    expect(fetch).toHaveBeenCalledWith('./api/network-adapters')
    expect(wrapper.findAll('input[type="checkbox"][id^="upnp_adapter_"]')).toHaveLength(3)
    expect(wrapper.text()).toContain('192.0.2.10')
    expect(wrapper.text()).toContain('Disconnected controller')
    await wrapper.get('#upnp_adapter_0').setValue(true)
    await wrapper.get('#upnp_adapter_1').setValue(true)
    expect(config.upnp_adapters).toBe('manual-id,Ethernet,Wi-Fi')
    await wrapper.get('#upnp_adapter_0').setValue(false)
    expect(config.upnp_adapters).toBe('manual-id,Wi-Fi')
    wrapper.unmount()
  })

  it('recognizes native IDs and IPv4 selectors and lets users clear the blacklist', async () => {
    const config = { upnp: true, upnp_adapters: 'ethernet-id,192.0.2.11', upnp_adapter_blacklist: 'tunnel' }
    const wrapper = mountNetwork(config)
    await flushPromises()

    expect(wrapper.get('#upnp_adapter_0').element.checked).toBe(true)
    expect(wrapper.get('#upnp_adapter_1').element.checked).toBe(true)
    await wrapper.get('#upnp_adapter_0').setValue(false)
    expect(config.upnp_adapters).toBe('192.0.2.11')
    await wrapper.get('#upnp_adapter_blacklist').setValue('')
    expect(config.upnp_adapter_blacklist).toBe('')
    wrapper.unmount()
  })

  it('keeps manual input usable when adapter enumeration fails', async () => {
    fetch.mockRejectedValue(new Error('unavailable'))
    const config = { upnp: true, upnp_adapters: '', upnp_adapter_blacklist: '' }
    const wrapper = mountNetwork(config)
    await flushPromises()

    await wrapper.get('#upnp_adapters').setValue('manual-id,192.0.2.11')
    expect(config.upnp_adapters).toBe('manual-id,192.0.2.11')
    wrapper.unmount()
  })

  it('preserves ordered Chinese names, IDs and addresses when saving another option', async () => {
    const selectors = '以太网,wifi-id,192.0.2.11'
    const context = {
      serialize: () => ({ locale: 'zh', upnp_adapters: selectors, upnp_adapter_blacklist: 'Meta Tunnel' }),
      tabs: configTabs,
    }
    expect(await Config.methods.save.call(context)).toBe(true)
    expect(JSON.parse(fetch.mock.calls.at(-1)[1].body)).toEqual({
      locale: 'zh', upnp_adapters: selectors, upnp_adapter_blacklist: 'Meta Tunnel',
    })
  })

  it('saves an explicit empty blacklist while removing ordinary defaults', async () => {
    const context = {
      serialize: () => ({ upnp: 'disabled', upnp_adapters: '', upnp_adapter_blacklist: '' }),
      tabs: configTabs,
    }
    expect(await Config.methods.save.call(context)).toBe(true)
    const [, request] = fetch.mock.calls.at(-1)
    expect(JSON.parse(request.body)).toEqual({ upnp_adapter_blacklist: '' })
  })
})
