// Claude Hardened - updates of the official Claude app.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Inside the sandbox Claude cannot update itself: its updater runs as a
// launchd job and writes to /Applications, both of which the sandbox refuses.
// The manager does it instead, outside the sandbox: it downloads Anthropic's
// disk image, checks the app in it (Anthropic's Developer ID, notarized by
// Apple, a newer version), and replaces the installed app while Claude is
// not running.

import Foundation

enum Updater {
    static let latestURL = URL(string: "https://claude.ai/api/desktop/darwin/universal/dmg/latest/redirect")!

    struct Latest {
        let url: URL
        let version: String?
    }

    /// Asks where the latest disk image is, without downloading it.
    static func checkLatest(completion: @escaping (Result<Latest, Error>) -> Void) {
        let session = URLSession(configuration: .ephemeral, delegate: NoRedirectDelegate(), delegateQueue: nil)
        var req = URLRequest(url: latestURL)
        req.httpMethod = "HEAD"
        req.timeoutInterval = 30
        session.dataTask(with: req) { _, resp, err in
            defer { session.finishTasksAndInvalidate() }
            if let e = err { completion(.failure(e)); return }
            guard let http = resp as? HTTPURLResponse else { completion(.failure(HardenedError("no answer"))); return }
            if let loc = http.value(forHTTPHeaderField: "Location"), let u = URL(string: loc, relativeTo: latestURL)?.absoluteURL {
                completion(.success(Latest(url: u, version: version(in: u.absoluteString))))
            } else if (200..<300).contains(http.statusCode) {
                completion(.success(Latest(url: latestURL, version: nil)))
            } else {
                completion(.failure(HardenedError("the download page answered \(http.statusCode)")))
            }
        }.resume()
    }

    /// A version number such as 1.2.3 (or 1.12345.6) in a download address.
    static func version(in text: String) -> String? {
        guard let r = text.range(of: #"[0-9]+\.[0-9]+\.[0-9]+"#, options: .regularExpression) else { return nil }
        return String(text[r])
    }

    enum Step { case downloading(Int64, Int64), checking, installing }

    struct Downloaded {
        let dmg: String
        let mountPoint: String
        let appInImage: String
        let info: ClaudeAppInfo
        let signature: String
    }

    /// Downloads and mounts the disk image and checks the app inside.
    static func download(teamID: String, paths: Paths, progress: @escaping (Step) -> Void,
                         completion: @escaping (Result<Downloaded, Error>) -> Void) {
        try? FileSystem.makePrivateDirectory(paths.updatesDir)
        let dest = paths.updatesDir + "/Claude.dmg"
        try? FileManager.default.removeItem(atPath: dest)
        var finished = false
        let delegate = DownloadDelegate(dest: dest, progress: progress) { err in
            guard !finished else { return }
            finished = true
            if let e = err { completion(.failure(e)); return }
            progress(.checking)
            completion(mountAndCheck(dmg: dest, teamID: teamID, paths: paths))
        }
        let session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
        session.downloadTask(with: latestURL).resume()
        session.finishTasksAndInvalidate()
    }

    static func mountAndCheck(dmg: String, teamID: String, paths: Paths) -> Result<Downloaded, Error> {
        let mount = paths.updatesDir + "/mount"
        _ = Shell.run("/usr/bin/hdiutil", ["detach", "-force", mount], timeout: 60)
        try? FileManager.default.createDirectory(atPath: mount, withIntermediateDirectories: true)
        let a = Shell.run("/usr/bin/hdiutil", ["attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint", mount, dmg], timeout: 300)
        guard a.ok else { return .failure(HardenedError("cannot open the disk image: \(a.stderr)")) }
        guard let name = (try? FileManager.default.contentsOfDirectory(atPath: mount))?.first(where: { $0.hasSuffix(".app") }) else {
            detach(mount)
            return .failure(HardenedError("no app in the disk image"))
        }
        let app = mount + "/" + name
        do {
            let info = try ClaudeAppInfo.read(app)
            let sig = Signature.verify(app: app, teamID: teamID, deep: true)
            guard sig.ok else { detach(mount); return .failure(HardenedError(sig.message)) }
            return .success(Downloaded(dmg: dmg, mountPoint: mount, appInImage: app, info: info, signature: sig.message))
        } catch {
            detach(mount)
            return .failure(error)
        }
    }

    static func detach(_ mount: String) {
        _ = Shell.run("/usr/bin/hdiutil", ["detach", "-force", mount], timeout: 60)
    }

    /// Replaces the installed app with the checked one. Claude must not run.
    /// The old app is kept until the new one is in place and checked again.
    static func install(_ d: Downloaded, over installed: String, teamID: String) -> Result<String, Error> {
        let fm = FileManager.default
        let old = installed + ".old-\(getpid())"
        do {
            try fm.moveItem(atPath: installed, toPath: old)
        } catch {
            return .failure(HardenedError("cannot replace \(installed) (\(error.localizedDescription)). macOS may need your permission: System Settings > Privacy & Security > App Management > Claude Hardened. Or install the update yourself from the opened disk image."))
        }
        let c = Shell.run("/usr/bin/ditto", [d.appInImage, installed], timeout: 600)
        let check = c.ok ? Signature.verify(app: installed, teamID: teamID, deep: true) : Signature.Result(ok: false, message: c.stderr, teamID: nil)
        if !check.ok {
            try? fm.removeItem(atPath: installed)
            try? fm.moveItem(atPath: old, toPath: installed)
            return .failure(HardenedError("the update could not be installed: \(check.message)"))
        }
        try? fm.removeItem(atPath: old)
        detach(d.mountPoint)
        try? fm.removeItem(atPath: d.dmg)
        return .success(d.info.versionText)
    }
}

/// Stops at the first redirect, to read where the latest disk image is.
private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

/// Saves the downloaded disk image and reports progress.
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
        do {
            try FileManager.default.moveItem(at: location, to: URL(fileURLWithPath: dest))
        } catch {
            done(error)
            return
        }
        if let http = downloadTask.response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            done(HardenedError("the download answered \(http.statusCode)"))
            return
        }
        done(nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let e = error { done(e) }
    }
}
