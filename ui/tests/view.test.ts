// @vitest-environment jsdom
// Unit tests for the view, in jsdom: what each step draws, that text is never read as markup, that buttons are disabled while the page
// waits, and that the presses reach the actions. The real look and the real accessibility are checked in the browser tests (e2e/).

import { beforeEach, describe, expect, it, vi } from 'vitest'
import { copy, problemMessage } from '../src/copy.ts'
import { initialState, reduce } from '../src/flow.ts'
import type { Event, State, WalletInfo } from '../src/flow.ts'
import { createView, statusText } from '../src/view.ts'
import type { Actions } from '../src/view.ts'

/** A wallet. */
const wallet: WalletInfo = { id: 'W', name: 'Test Wallet', icon: null }
/** The actions, as spies. */
let actions: { [K in keyof Actions]: ReturnType<typeof vi.fn> }
/** The two nodes the view draws into. */
let stage: HTMLElement
/** The live region. */
let status: HTMLElement
/** The view under test. */
let view: ReturnType<typeof createView>

/**
 * Applies events to the first state.
 * @param events - the events
 * @param from - where to start
 * @returns the state
 */
function after(events: Event[], from: State = reduce(initialState(true), { type: 'wallets', wallets: [wallet] })): State {
  return events.reduce(reduce, from)
}

beforeEach(() => {
  document.body.replaceChildren()
  stage = document.createElement('div')
  status = document.createElement('div')
  document.body.append(stage, status)
  actions = { connect: vi.fn(), chooseAccount: vi.fn(), sign: vi.fn(), back: vi.fn() }
  view = createView({ stage, status }, actions as unknown as Actions)
})

describe('the wallet list', () => {
  it('has a native list with one native button per wallet', () => {
    view.render(after([]))
    expect(stage.querySelectorAll('ul > li > button')).toHaveLength(1)
    expect(stage.querySelector('button')?.textContent).toBe('Connect Test Wallet')
    expect(stage.querySelector('ul')?.getAttribute('aria-label')).toBe(copy.walletsLabel)
    expect(stage.querySelector('h2')?.textContent).toBe(copy.walletsHeading)
  })

  it('says it is looking at first, and that none was found afterwards', () => {
    view.render(initialState(true))
    expect(stage.textContent).toContain(copy.looking)
    view.render(reduce(initialState(true), { type: 'settled' }))
    expect(stage.textContent).toContain(copy.noWallets)
    expect(stage.querySelector('button')).toBeNull()
  })

  it('sends a press to the connect action with the wallet’s id', () => {
    view.render(after([]))
    stage.querySelector('button')?.click()
    expect(actions.connect).toHaveBeenCalledWith('W')
  })

  it('disables the buttons and says what is happening while it waits', () => {
    view.render(after([{ type: 'connect', walletId: 'W' }]))
    expect(stage.querySelector('button')?.disabled).toBe(true)
    expect(status.textContent).toBe(copy.connecting('Test Wallet'))
  })

  it('shows a wallet’s name as text, never as markup', () => {
    const hostile: WalletInfo = { id: 'H', name: '<img src=x onerror=alert(1)>', icon: null }
    view.render(reduce(initialState(true), { type: 'wallets', wallets: [hostile] }))
    expect(stage.querySelector('img')).toBeNull()
    expect(stage.querySelector('button')?.textContent).toBe('Connect <img src=x onerror=alert(1)>')
  })

  it('draws the icon as decoration, with no text of its own', () => {
    const icon = 'data:image/png;base64,AAAA'
    view.render(reduce(initialState(true), { type: 'wallets', wallets: [{ ...wallet, icon }] }))
    const image = stage.querySelector('img')
    expect(image?.getAttribute('src')).toBe(icon)
    expect(image?.getAttribute('alt')).toBe('')
  })

  it('shows a notice from the last attempt in the status region, in problem tone', () => {
    view.render(after([{ type: 'connect', walletId: 'W' }, { type: 'fail', problem: 'declined' }]))
    expect(status.textContent).toBe(problemMessage('declined'))
    expect(status.dataset.tone).toBe('problem')
    expect(stage.querySelector('button')?.disabled).toBe(false)
  })
})

describe('the account choice', () => {
  it('is a labelled native select, drawn only when there are several accounts', () => {
    const accounts = [{ index: 0, shortAddress: '0xab12…ab12' }, { index: 1, shortAddress: '0xcd34…cd34' }]
    view.render(after([{ type: 'connect', walletId: 'W' }, { type: 'accounts', accounts }]))
    const select = stage.querySelector('label > select') as HTMLSelectElement
    expect([...select.options].map((o) => o.textContent)).toEqual(['Account 1: 0xab12…ab12', 'Account 2: 0xcd34…cd34'])
    select.value = '1'
    ;(stage.querySelectorAll('button')[0] as HTMLButtonElement).click()
    expect(actions.chooseAccount).toHaveBeenCalledWith(1)
    ;(stage.querySelectorAll('button')[1] as HTMLButtonElement).click()
    expect(actions.back).toHaveBeenCalled()
  })

  it('has no select with one account', () => {
    view.render(after([{ type: 'connect', walletId: 'W' }, { type: 'accounts', accounts: [{ index: 0, shortAddress: 'x' }] }]))
    expect(stage.querySelector('select')).toBeNull()
  })
})

describe('the review', () => {
  /** The review step with a message. */
  const reviewing = () => after([{ type: 'connect', walletId: 'W' }, { type: 'accounts', accounts: [{ index: 0, shortAddress: '0xab12…ab12' }] }, { type: 'challenge', message: 'line one\nline <b>two</b>', address: '0xab12…ab12' }])

  it('shows the exact message in an open details element, keeping its line breaks and reading no markup', () => {
    view.render(reviewing())
    const details = stage.querySelector('details') as HTMLDetailsElement
    expect(details.open).toBe(true)
    expect(details.querySelector('summary')?.textContent).toBe(copy.detailsSummary)
    expect(details.querySelector('pre')?.textContent).toBe('line one\nline <b>two</b>')
    expect(details.querySelector('b')).toBeNull()
  })

  it('names who is signing by the short address only', () => {
    view.render(reviewing())
    expect(stage.textContent).toContain(copy.reviewIntro('0xab12…ab12'))
  })

  it('has a Sign in button that is the second press', () => {
    view.render(reviewing())
    const buttons = [...stage.querySelectorAll('button')]
    expect(buttons.map((b) => b.textContent)).toEqual([copy.signButton, copy.otherWallet])
    expect(actions.sign).not.toHaveBeenCalled()
    buttons[0]?.click()
    expect(actions.sign).toHaveBeenCalledTimes(1)
  })

  it('keeps the message and disables the buttons while the wallet asks', () => {
    view.render(after([{ type: 'sign' }], reviewing()))
    expect(stage.querySelector('pre')?.textContent).toContain('line one')
    expect([...stage.querySelectorAll('button')].every((b) => b.disabled)).toBe(true)
    expect(status.textContent).toBe(copy.signing)
    expect(status.dataset.tone).toBe('info')
  })

  it('says it is checking, and then that it is done', () => {
    view.render(after([{ type: 'sign' }, { type: 'signed' }], reviewing()))
    expect(status.textContent).toBe(copy.checking)
    view.render(after([{ type: 'sign' }, { type: 'signed' }, { type: 'done' }], reviewing()))
    expect(status.textContent).toBe(copy.done)
  })
})

describe('a stop', () => {
  it('has no button and says what happened and what to do', () => {
    view.render(initialState(false))
    expect(stage.querySelector('button')).toBeNull()
    expect(stage.querySelector('h2')?.textContent).toBe(copy.stoppedHeading)
    expect(status.textContent).toBe(problemMessage('missing-request'))
    expect(status.dataset.tone).toBe('problem')
  })
})

describe('focus', () => {
  it('moves to the new heading when the view changes, and not on the first draw', () => {
    view.render(after([]))
    expect(document.activeElement).toBe(document.body)
    view.render(after([{ type: 'connect', walletId: 'W' }, { type: 'accounts', accounts: [{ index: 0, shortAddress: 'a' }, { index: 1, shortAddress: 'b' }] }]))
    expect(document.activeElement).toBe(stage.querySelector('h2'))
    expect(stage.querySelector('h2')?.getAttribute('tabindex')).toBe('-1')
  })
})

// A live region is read out when its text changes, so the page must change it exactly when something new has happened.
describe('the live region', () => {
  it('is left alone when only the wallet list changes', () => {
    const first = after([{ type: 'connect', walletId: 'W' }])
    view.render(first)
    status.textContent = 'sentinel'
    // A new wallet registers: the step is the same object, so the words are not set again.
    view.render(reduce(first, { type: 'wallets', wallets: [wallet, { id: 'X', name: 'Other', icon: null }] }))
    expect(status.textContent).toBe('sentinel')
  })

  it('says the same problem again after emptying the region, on a timer', () => {
    vi.useFakeTimers()
    try {
      const declined = after([{ type: 'connect', walletId: 'W' }, { type: 'fail', problem: 'declined' }])
      view.render(declined)
      expect(status.textContent).toBe(problemMessage('declined'))
      // The person tries again and is declined again: a new step with the same words.
      view.render(after([{ type: 'connect', walletId: 'W' }, { type: 'fail', problem: 'declined' }], declined))
      expect(status.textContent).toBe('')
      vi.advanceTimersByTime(150)
      expect(status.textContent).toBe(problemMessage('declined'))
    } finally {
      vi.useRealTimers()
    }
  })

  it('drops a delayed repeat when newer words have arrived', () => {
    vi.useFakeTimers()
    try {
      const declined = after([{ type: 'connect', walletId: 'W' }, { type: 'fail', problem: 'declined' }])
      view.render(declined)
      view.render(after([{ type: 'connect', walletId: 'W' }, { type: 'fail', problem: 'declined' }], declined))
      // Before the timer runs, the page moves on to waiting for the wallet.
      view.render(after([{ type: 'connect', walletId: 'W' }], declined))
      vi.advanceTimersByTime(150)
      expect(status.textContent).toBe(copy.connecting('Test Wallet'))
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('statusText', () => {
  it('is empty where there is nothing to say', () => {
    expect(statusText({ kind: 'choose', notice: null })).toBe('')
    expect(statusText({ kind: 'pick', wallet, accounts: [] })).toBe('')
  })
})
