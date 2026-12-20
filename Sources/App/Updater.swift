// Claude Hardened - updates of the official Claude app.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Inside the sandbox Claude cannot update itself: its updater runs as a
// launchd job and writes to /Applications, both of which the sandbox refuses.
// The manager does it instead, outside the sandbox. It reads Anthropic's
// release feed for macOS (the feed Claude's own updater and Homebrew use),
// downloads the app archive from Anthropic's download server, checks the app
// in it (Anthropic's Developer ID, notarized by Apple, a newer version), and
// replaces the installed app while Claude is not running.

import Foundation

enum Updater {
    static let feedURL = URL(string: "https://downloads.claude.ai/releases/darwin/universal/RELEASES.json")!
    /// Archives are accepted from this server only.
    static let downloadHost = "downloads.claude.ai"

    struct Latest {
        let version: String
        let url: URL
        let published: String?
    }

    /// Reads the release feed: the current version and its archive.
    static func checkLatest(completion: @escaping (Result<Latest, Error>) -> Void) {
        var req = URLRequest(url: feedURL)
        req.timeoutInterval = 30
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let session = URLSession(configuration: .ephemeral)
        session.dataTask(with: req) { data, resp, err in
            defer { session.finishTasksAndInvalidate() }
            if let e = err { completion(.failure(e)); return }
            guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode), let d = data else {
                completion(.failure(HardenedError("the release feed answered \((resp as? HTTPURLResponse)?.statusCode ?? 0)")))
                return
            }
            completion(parseFeed(d))
        }.resume()
    }

    /// {"currentRelease": "1.2.3", "releases": [{"version": "1.2.3",
    ///  "updateTo": {"version": "1.2.3", "url": "https://…/Claude-….zip", "pub_date": "…"}}]}
    static func parseFeed(_ data: Data) -> Result<Latest, Error> {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let current = obj["currentRelease"] as? String,
              let releases = obj["releases"] as? [[String: Any]] else {
            return .failure(HardenedError("the release feed has an unknown format"))
        }
        let entry = releases.first { ($0["version"] as? String) == current } ?? releases.last
        guard let update = entry?["updateTo"] as? [String: Any],
              let urlText = update["url"] as? String, let url = URL(string: urlText) else {
            return .failure(HardenedError("the release feed names no archive for \(current)"))
        }
        guard url.scheme == "https", url.host == downloadHost, url.pathExtension == "zip" else {
            return .failure(HardenedError("the release feed points to an unexpected address: \(urlText)"))
        }
        return .success(Latest(version: (update["version"] as? String) ?? current, url: url,
                               published: update["pub_date"] as? String))
    }

    enum Step { case downloading(Int64, Int64), checking, installing }

    struct Downloaded {
        let archive: String
        let folder: String
        let appInArchive: String
        let info: ClaudeAppInfo
        let signature: String
    }

    /// Downloads and unpacks the archive and checks the app inside.
    static func download(_ latest: Latest, teamID: String, paths: Paths, progress: @escaping (Step) -> Void,
                         completion: @escaping (Result<Downloaded, Error>) -> Void) {
        try? FileSystem.makePrivateDirectory(paths.updatesDir)
        let dest = paths.updatesDir + "/Claude.zip"
        try? FileManager.default.removeItem(atPath: dest)
        var finished = false
        let delegate = DownloadDelegate(dest: dest, progress: progress) { err in
            guard !finished else { return }
            finished = true
            if let e = err { completion(.failure(e)); return }
            progress(.checking)
            completion(unpackAndCheck(archive: dest, teamID: teamID, paths: paths))
        }
        let session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
        session.downloadTask(with: latest.url).resume()
        session.finishTasksAndInvalidate()
    }

    static func unpackAndCheck(archive: String, teamID: String, paths: Paths) -> Result<Downloaded, Error> {
        let folder = paths.updatesDir + "/unpacked"
        try? FileManager.default.removeItem(atPath: folder)
        try? FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        let x = Shell.run("/usr/bin/ditto", ["-x", "-k", archive, folder], timeout: 600)
        guard x.ok else { return .failure(HardenedError("cannot unpack the update: \(x.stderr)")) }
        guard let name = (try? FileManager.default.contentsOfDirectory(atPath: folder))?.first(where: { $0.hasSuffix(".app") }) else {
            return .failure(HardenedError("no app in the update archive"))
        }
        let app = folder + "/" + name
        do {
            let info = try ClaudeAppInfo.read(app)
            let sig = Signature.verify(app: app, teamID: teamID, deep: true)
            guard sig.ok else { return .failure(HardenedError(sig.message)) }
            return .success(Downloaded(archive: archive, folder: folder, appInArchive: app, info: info, signature: sig.message))
        } catch {
            return .failure(error)
        }
    }

    /// Removes a downloaded update that is not installed.
    static func discard(_ d: Downloaded) {
        try? FileManager.default.removeItem(atPath: d.folder)
        try? FileManager.default.removeItem(atPath: d.archive)
    }

    /// Replaces the installed app with the checked one. Claude must not run.
    /// The old app is kept until the new one is in place and checked again.
    static func install(_ d: Downloaded, over installed: String, teamID: String) -> Result<String, Error> {
        let fm = FileManager.default
        let old = installed + ".old-\(getpid())"
        do {
            try fm.moveItem(atPath: installed, toPath: old)
        } catch {
            return .failure(HardenedError("cannot replace \(installed) (\(error.localizedDescription)). macOS may need your permission: System Settings > Privacy & Security > App Management > Claude Hardened. Or install the update yourself: drag the checked Claude app shown in Finder to the Applications folder."))
        }
        let c = Shell.run("/usr/bin/ditto", [d.appInArchive, installed], timeout: 600)
        let check = c.ok ? Signature.verify(app: installed, teamID: teamID, deep: true) : Signature.Result(ok: false, message: c.stderr, teamID: nil)
        if !check.ok {
            try? fm.removeItem(atPath: installed)
            try? fm.moveItem(atPath: old, toPath: installed)
            return .failure(HardenedError("the update could not be installed: \(check.message)"))
        }
        try? fm.removeItem(atPath: old)
        discard(d)
        return .success(d.info.versionText)
    }
}

/// Saves the downloaded archive and reports progress.
private final class DownloadDelegate: NSObject, URLSessionDownloadDelegate {
    let dest: String
    let progress: (Updater.Step) -> Void
    let done: (Error?) -> Void

    init(dest: String, progress: @escaping (Updater.Step) -> Void, done: @escaping (Error?) -> Void) {
        self.dest = dest
        self.progress = progress
        self.done = done
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didWriteData bytesWritten: Int64,
                    totalBytesWritten: Int64, totalBytesExpectedToWrite: Int64) {
        progress(.downloading(totalBytesWritten, totalBytesExpectedToWrite))
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL) {
        if let http = downloadTask.response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            done(HardenedError("the download answered \(http.statusCode)"))
            return
        }
        do {
            try FileManager.default.moveItem(at: location, to: URL(fileURLWithPath: dest))
        } catch {
            done(error)
            return
        }
        done(nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let e = error { done(e) }
    }
}
