import { MongoClient, type Db } from "mongodb";
import { mongoConfig } from "./env";

const g = globalThis as unknown as { __autosocMongo?: Promise<MongoClient> };

export class MongoUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MongoUnavailableError";
  }
}

/** Server-only, read-only access. Credentials stay in this process. */
export async function getDb(): Promise<Db> {
  const { uri, db } = mongoConfig();
  if (!uri) throw new MongoUnavailableError("No MongoDB URI configured (AUTOSOC_MONGO_URI / MONGODB_URI).");
  if (!g.__autosocMongo) {
    const client = new MongoClient(uri, { serverSelectionTimeoutMS: 2500, appName: "autosoc-gui" });
    g.__autosocMongo = client.connect();
    g.__autosocMongo.catch(() => {
      g.__autosocMongo = undefined;
    });
  }
  try {
    const client = await g.__autosocMongo;
    return client.db(db);
  } catch {
    // Never echo the driver message: it can contain the connection string.
    throw new MongoUnavailableError("MongoDB is not reachable.");
  }
}
