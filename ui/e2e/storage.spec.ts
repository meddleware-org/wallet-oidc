// Nothing is stored in the visitor's browser, and no other host is asked for anything, before the visitor acts (PECR Sch. A1; the
// workspace's docs/legal/STORAGE_LEDGER.md and decision D134): the fleet's shared check, over the page with a request and without one.
// The full sign-in is checked in signin.spec.ts ("the whole sign-in on one origin"), which also reads the storage after it.

import { defineStorageSuite } from '@meddleware/frontend-config/storage'
import { authorizeUrl } from './helpers.ts'

// No key is allowed: the page writes nothing at all.
defineStorageSuite({ 'login page': authorizeUrl(), 'login page without a request': '/ui/' })
