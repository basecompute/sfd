/** Zod compiles object parsers with `new Function` unless told not to, and probes for it on first use. */
import { z } from 'zod';

z.config({ jitless: true });
