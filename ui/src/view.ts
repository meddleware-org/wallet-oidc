// The view: draws the flow's state with native elements and sends the person's presses back as actions. No logic about the flow
// lives here; if a rule decides what happens next, it is in `flow.ts`.
//
// What it draws: a heading and a native list of wallets with one button each; a native select only when a wallet shared several
// accounts; the exact message in a native details element before the wallet is asked to sign; and a status region (`role="status"`)
// for what is happening and what went wrong. All text goes in through `textContent`, so nothing a wallet or the provider sends can
// become markup. No inline style is set anywhere: classes in `style.css` do the styling.

import { copy, problemMessage } from './copy.ts'
import { isBusy } from './flow.ts'
import type { Step, State, WalletInfo } from './flow.ts'

/** What a press can ask for. */
export interface Actions {
  /**
   * A wallet's button was pressed.
   * @param walletId - the wallet's id
   */
  connect(walletId: string): void
  /**
   * The account choice was confirmed.
   * @param index - the chosen account's place in the list
   */
  chooseAccount(index: number): void
  /** The Sign in button was pressed. */
  sign(): void
  /** The person asked for another wallet. */
  back(): void
}

/** The two places the view draws into. */
export interface Mount {
  /** Holds the heading, the controls and the message of the current step. */
  readonly stage: HTMLElement
  /** The live region for progress and problems. */
  readonly status: HTMLElement
}

/** What the view offers the entry point. */
export interface View {
  /**
   * Draws a state.
   * @param state - the state to draw
   */
  render(state: State): void
}

/** The identifier of each step's heading, which `aria-labelledby` and the focus move use. */
const HEADING_ID = 'step-title'

/**
 * Makes an element.
 * @param tag - the tag name
 * @param text - its text content, or `undefined` for none
 * @param className - a class from `style.css`
 * @returns the element
 */
function el<K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, className?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)
  if (text !== undefined) node.textContent = text
  if (className !== undefined) node.className = className
  return node
}

/**
 * Makes a button.
 * @param label - its text
 * @param onPress - what a press does
 * @param busy - whether to disable it
 * @param secondary - whether it is the quieter kind
 * @returns the button
 */
function button(label: string, onPress: () => void, busy: boolean, secondary = false): HTMLButtonElement {
  const node = el('button', label, secondary ? 'button button-quiet' : 'button')
  node.type = 'button'
  node.disabled = busy
  node.addEventListener('click', onPress)
  return node
}

/**
 * The words for the status region at a step.
 * @param step - the step
 * @returns the status text, or an empty string when there is nothing to say
 */
export function statusText(step: Step): string {
  switch (step.kind) {
    case 'connecting':
      return copy.connecting(step.wallet.name)
    case 'preparing':
      return copy.preparing
    case 'signing':
      return copy.signing
    case 'checking':
      return copy.checking
    case 'done':
      return copy.done
    case 'stopped':
      return problemMessage(step.problem)
    case 'choose':
    case 'review':
      return step.notice === null ? '' : problemMessage(step.notice)
    case 'pick':
      return ''
  }
}

/**
 * Whether the status words at a step report a problem (and not progress).
 * @param step - the step
 * @returns `true` for a stop or a notice
 */
function isProblem(step: Step): boolean {
  return step.kind === 'stopped' || ((step.kind === 'choose' || step.kind === 'review') && step.notice !== null)
}

/**
 * The heading text of a step.
 * @param step - the step
 * @returns the heading
 */
function headingFor(step: Step): string {
  switch (step.kind) {
    case 'pick':
      return copy.pickHeading
    case 'review':
    case 'signing':
    case 'checking':
    case 'done':
      return copy.reviewHeading
    case 'stopped':
      return copy.stoppedHeading
    default:
      return copy.walletsHeading
  }
}

/**
 * Which view a step belongs to. The steps of one view share its nodes, so focus is moved only when the view changes.
 * @param step - the step
 * @returns the view's name
 */
function viewOf(step: Step): 'wallets' | 'pick' | 'review' | 'stopped' {
  switch (step.kind) {
    case 'pick':
      return 'pick'
    case 'review':
    case 'signing':
    case 'checking':
    case 'done':
      return 'review'
    case 'stopped':
      return 'stopped'
    default:
      return 'wallets'
  }
}

/**
 * Creates the view.
 * @param mount - where to draw
 * @param actions - what the presses do
 * @returns the view
 */
export function createView(mount: Mount, actions: Actions): View {
  /** The view drawn last, so a repeated state does not move focus. */
  let lastView: string | null = null
  /** Whether the page was waiting at the last draw, so the end of a wait returns focus to the heading. */
  let lastBusy = false
  /** The step drawn last. The live region changes only when the step does, so a wallet that registers or the settle timer does not make the same words be read out again. */
  let lastStep: Step | null = null
  /** Counts changes to the live region, so a delayed re-set of the words is dropped if newer words arrived first. */
  let sayCount = 0

  /**
   * Draws the wallet list, or the sentence that says there is none.
   * @param state - the state
   * @param busy - whether the buttons are disabled
   * @returns the nodes
   */
  const walletsBody = (state: State, busy: boolean): HTMLElement[] => {
    if (state.wallets.length === 0) return [el('p', state.settled ? copy.noWallets : copy.looking)]
    const list = el('ul', undefined, 'wallets')
    list.setAttribute('role', 'list')
    list.setAttribute('aria-label', copy.walletsLabel)
    for (const wallet of state.wallets) list.append(walletItem(wallet, busy))
    return [list]
  }

  /**
   * Draws one wallet's list item.
   * @param wallet - the wallet
   * @param busy - whether its button is disabled
   * @returns the item
   */
  const walletItem = (wallet: WalletInfo, busy: boolean): HTMLLIElement => {
    const item = el('li')
    const press = button(copy.connectWith(wallet.name), () => actions.connect(wallet.id), busy)
    if (wallet.icon !== null) {
      const icon = el('img', undefined, 'wallet-icon')
      icon.src = wallet.icon
      icon.alt = ''
      icon.width = 24
      icon.height = 24
      press.prepend(icon)
    }
    item.append(press)
    return item
  }

  /**
   * Draws the account choice.
   * @param step - the pick step
   * @returns the nodes
   */
  const pickBody = (step: Extract<Step, { kind: 'pick' }>): HTMLElement[] => {
    const select = el('select')
    select.name = 'account'
    for (const account of step.accounts) {
      const option = el('option', copy.accountOption(account.index + 1, account.shortAddress))
      option.value = String(account.index)
      select.append(option)
    }
    // A label that wraps its control names it without an `id` and a `for`.
    const label = el('label', undefined, 'field')
    label.append(copy.accountLabel, select)
    const row = el('p', undefined, 'actions')
    row.append(
      button(copy.useAccount, () => actions.chooseAccount(Number(select.value)), false),
      button(copy.otherWallet, actions.back, false, true),
    )
    return [el('p', copy.pickIntro), label, row]
  }

  /**
   * Draws the message review: who signs, the exact text in a details element that starts open, and the Sign in button.
   * @param step - a review, signing, checking or done step
   * @param busy - whether the buttons are disabled
   * @returns the nodes
   */
  const reviewBody = (step: Extract<Step, { kind: 'review' | 'signing' | 'checking' | 'done' }>, busy: boolean): HTMLElement[] => {
    const details = el('details')
    details.open = true
    const text = el('pre', step.message, 'message')
    details.append(el('summary', copy.detailsSummary), el('p', copy.detailsHelp), text)
    const row = el('p', undefined, 'actions')
    row.append(
      button(copy.signButton, actions.sign, busy),
      button(copy.otherWallet, actions.back, busy, true),
    )
    return [el('p', copy.reviewIntro(step.address)), details, el('p', copy.reviewSafe), el('p', copy.reviewValid), row]
  }

  /**
   * Puts words in the live region. When the words are the same as those already there (the same problem twice), the region is emptied
   * and filled again a moment later, so a screen reader reads them again. A timer is used, not an animation frame, because a page that
   * is not being painted gets no frames.
   * @param text - the words, or an empty string
   */
  const say = (text: string): void => {
    sayCount += 1
    const mine = sayCount
    if (text !== '' && text === mount.status.textContent) {
      mount.status.textContent = ''
      setTimeout(() => {
        if (mine === sayCount) mount.status.textContent = text
      }, 100)
      return
    }
    mount.status.textContent = text
  }

  return {
    render(state) {
      const { step } = state
      const busy = isBusy(step)
      const view = viewOf(step)
      // A wallet button that had focus keeps it when the list is redrawn for a new wallet.
      const focusedKey = document.activeElement instanceof HTMLButtonElement ? document.activeElement.textContent : null

      const section = el('section')
      section.setAttribute('aria-labelledby', HEADING_ID)
      const heading = el('h2', headingFor(step))
      heading.id = HEADING_ID
      // A heading takes focus from a script only with a tabindex, and -1 keeps it out of the tab order.
      heading.tabIndex = -1
      section.append(heading)
      switch (step.kind) {
        case 'pick':
          section.append(...pickBody(step))
          break
        case 'review':
        case 'signing':
        case 'checking':
        case 'done':
          section.append(...reviewBody(step, busy))
          break
        case 'stopped':
          break
        default:
          section.append(el('p', copy.intro), ...walletsBody(state, busy))
      }
      mount.stage.replaceChildren(section)

      // Focus follows the person to a new view, and back to the heading when a wait ends (a disabled button cannot keep focus). Within
      // one view, a redraw for a new wallet keeps focus on the button that had it.
      if (lastView !== null && !busy && (view !== lastView || lastBusy)) heading.focus()
      else if (focusedKey !== null && !busy) {
        const again = [...mount.stage.querySelectorAll('button')].find((b) => b.textContent === focusedKey)
        again?.focus()
      }
      lastView = view
      lastBusy = busy
      // The words change only when the step does. The tone only styles the panel (a bar of another colour); the words carry the meaning.
      if (step !== lastStep) {
        mount.status.dataset.tone = isProblem(step) ? 'problem' : 'info'
        say(statusText(step))
      }
      lastStep = step
    },
  }
}
