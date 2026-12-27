/**
 * IndexedDB adapter for result-history snapshots.
 * This module has no UI, localization, or application-state dependencies.
 * Keep the database name, version, and object-store name stable for user data.
 */
export type ResultHistoryDatabaseRecord<TSummary, TSnapshot, TMode extends string> = {
  id: string;
  mode: TMode;
  savedAt: number;
  libraryLabel?: string;
  librarySnapshot?: TSnapshot;
  premiumRouteCount?: number;
  resultCount: number;
  summaryText: string;
  summary: TSummary;
  legacyLimited?: boolean;
};

export type ResultHistoryDatabase<TSummary, TSnapshot, TMode extends string> = {
  isAvailable(): Promise<boolean>;
  put(record: ResultHistoryDatabaseRecord<TSummary, TSnapshot, TMode>): Promise<boolean>;
  getSummary(id: string): Promise<TSummary | null>;
  getLibrarySnapshot(id: string, mode: TMode): Promise<TSnapshot | undefined>;
  list(mode: TMode, limit: number): Promise<Array<ResultHistoryDatabaseRecord<TSummary, TSnapshot, TMode>>>;
  remove(id: string): Promise<void>;
  prune(mode: TMode, keepIDs: Set<string>): Promise<void>;
};

export function createResultHistoryDatabase<TSummary, TSnapshot extends { version?: number; mode?: TMode }, TMode extends string>(
  databaseName: string,
  databaseVersion: number,
  storeName: string,
): ResultHistoryDatabase<TSummary, TSnapshot, TMode> {
  let databasePromise: Promise<IDBDatabase | null> | null = null;

  function open(): Promise<IDBDatabase | null> {
    if (typeof window === "undefined" || typeof window.indexedDB === "undefined") return Promise.resolve(null);
    if (!databasePromise) {
      databasePromise = new Promise(resolve => {
        let settled = false;
        const finish = (database: IDBDatabase | null) => {
          if (settled) {
            if (database) database.close();
            return;
          }
          settled = true;
          resolve(database);
        };
        try {
          const request = window.indexedDB.open(databaseName, databaseVersion);
          request.onupgradeneeded = () => {
            const database = request.result;
            if (!database.objectStoreNames.contains(storeName)) database.createObjectStore(storeName, { keyPath: "id" });
          };
          request.onsuccess = () => {
            const database = request.result;
            database.onversionchange = () => {
              database.close();
              databasePromise = null;
            };
            finish(database);
          };
          request.onerror = () => finish(null);
          request.onblocked = () => finish(null);
        } catch { finish(null); }
      });
    }
    return databasePromise;
  }

  function put(record: ResultHistoryDatabaseRecord<TSummary, TSnapshot, TMode>): Promise<boolean> {
    return open().then(database => {
      if (!database || !record.summary) return false;
      return new Promise<boolean>(resolve => {
        try {
          const transaction = database.transaction(storeName, "readwrite");
          transaction.objectStore(storeName).put(record);
          transaction.oncomplete = () => resolve(true);
          transaction.onerror = () => resolve(false);
          transaction.onabort = () => resolve(false);
        } catch { resolve(false); }
      });
    });
  }

  function getSummary(id: string): Promise<TSummary | null> {
    return open().then(database => {
      if (!database) return null;
      return new Promise<TSummary | null>(resolve => {
        try {
          const request = database.transaction(storeName, "readonly").objectStore(storeName).get(id);
          request.onsuccess = () => {
            const record = request.result as ResultHistoryDatabaseRecord<TSummary, TSnapshot, TMode> | undefined;
            resolve(record && record.summary && typeof record.summary === "object" ? record.summary : null);
          };
          request.onerror = () => resolve(null);
        } catch { resolve(null); }
      });
    });
  }

  function getLibrarySnapshot(id: string, mode: TMode): Promise<TSnapshot | undefined> {
    return open().then(database => {
      if (!database) return undefined;
      return new Promise<TSnapshot | undefined>(resolve => {
        try {
          const request = database.transaction(storeName, "readonly").objectStore(storeName).get(id);
          request.onsuccess = () => {
            const record = request.result as ResultHistoryDatabaseRecord<TSummary, TSnapshot, TMode> | undefined;
            const snapshot = record && record.librarySnapshot;
            resolve(snapshot && (snapshot.version === 1 || snapshot.version === 2) && snapshot.mode === mode ? snapshot : undefined);
          };
          request.onerror = () => resolve(undefined);
        } catch { resolve(undefined); }
      });
    });
  }

  function list(mode: TMode, limit: number): Promise<Array<ResultHistoryDatabaseRecord<TSummary, TSnapshot, TMode>>> {
    return open().then(database => {
      if (!database) return [];
      return new Promise<Array<ResultHistoryDatabaseRecord<TSummary, TSnapshot, TMode>>>(resolve => {
        const records: Array<ResultHistoryDatabaseRecord<TSummary, TSnapshot, TMode>> = [];
        try {
          const request = database.transaction(storeName, "readonly").objectStore(storeName).openCursor();
          request.onsuccess = () => {
            const cursor = request.result;
            if (!cursor) {
              records.sort((a, b) => b.savedAt - a.savedAt || b.id.localeCompare(a.id));
              resolve(records.slice(0, limit));
              return;
            }
            const record = cursor.value as ResultHistoryDatabaseRecord<TSummary, TSnapshot, TMode>;
            if (record && record.mode === mode && typeof record.id === "string" && record.summary) records.push(record);
            cursor.continue();
          };
          request.onerror = () => resolve([]);
        } catch { resolve([]); }
      });
    });
  }

  function remove(id: string): Promise<void> {
    return open().then(database => new Promise<void>(resolve => {
      if (!database) { resolve(); return; }
      try {
        const transaction = database.transaction(storeName, "readwrite");
        transaction.objectStore(storeName).delete(id);
        transaction.oncomplete = () => resolve();
        transaction.onerror = () => resolve();
        transaction.onabort = () => resolve();
      } catch { resolve(); }
    }));
  }

  function prune(mode: TMode, keepIDs: Set<string>): Promise<void> {
    return open().then(database => new Promise<void>(resolve => {
      if (!database) { resolve(); return; }
      try {
        const transaction = database.transaction(storeName, "readwrite");
        const request = transaction.objectStore(storeName).openCursor();
        request.onsuccess = () => {
          const cursor = request.result;
          if (!cursor) return;
          const record = cursor.value as { id?: unknown; mode?: unknown };
          if (record && record.mode === mode && typeof record.id === "string" && !keepIDs.has(record.id)) cursor.delete();
          cursor.continue();
        };
        transaction.oncomplete = () => resolve();
        transaction.onerror = () => resolve();
        transaction.onabort = () => resolve();
      } catch { resolve(); }
    }));
  }

  return { isAvailable: () => open().then(database => Boolean(database)), put, getSummary, getLibrarySnapshot, list, remove, prune };
}
