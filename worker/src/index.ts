import { checkAgentRelease } from "./agent/releases";
import { app } from "./app";
import type { Env } from "./env";
import { clearOldOutput } from "./routes/actions";
import { connectorWatch, tokenNotice } from "./web/addresses";

export { FleetHub } from "./fleet/hub";

const DAILY_HOUR = 3;

export default {
  fetch: app.fetch,
  scheduled: (controller, env, context) => {
    context.waitUntil(connectorWatch(env));
    if (new Date(controller.scheduledTime).getUTCHours() !== DAILY_HOUR) return;
    context.waitUntil(checkAgentRelease(env));
    context.waitUntil(clearOldOutput(env.DB));
    context.waitUntil(tokenNotice(env));
  },
} satisfies ExportedHandler<Env>;
