import type { IocSet } from "./iocs.js";
export declare const DEFAULT_IOC_URL = "https://raw.githubusercontent.com/stgllghr/wormsign/main/data/iocs/";
/**
 * Downloads the five IOC files and validates them (every entry must carry a source
 * URL, all five must share one real date as their version, not after tomorrow).
 * Data dated after the bundled data replaces the local cache, whatever the cache's
 * own date, and scans then add its IOCs to the bundled ones. Older data, or data of
 * the same date and content, is already in this release, so nothing is written
 * (`written: false`), which is not an error. A bad or partial download leaves the
 * previous cache untouched. The download is trusted as much as the repository it
 * comes from: there is no signature, so pin `--url` to a commit to fix what you get.
 */
export declare function updateIocs(baseUrl: string, dir?: string, fetchImpl?: typeof fetch, now?: Date): Promise<IocSet & {
    written: boolean;
}>;
