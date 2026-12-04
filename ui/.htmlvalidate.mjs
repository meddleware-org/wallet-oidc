// HTML-validate configuration for index.html: the fleet's shared rule set, unchanged (semantic markup, accessible names, no inline
// styles). `npm run lint:html` reads this file.
import { htmlValidateConfig } from '@meddleware/frontend-config/html-validate'

// The one export HTML-validate reads; the shared package supplies every rule.
export default htmlValidateConfig()
