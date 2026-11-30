import { serveProcessModule } from "@self/kernel";

serveProcessModule({
  async shutdown() {
    if (process.argv[2] === "failure") throw new Error("fixture cleanup failed");
  },
});
