import Foundation

enum AccessPeriod: String, CaseIterable {
    case pastHour = "Past Hour"
    case today = "Today"
    case thisWeek = "This Week"
    case lastWeek = "Last Week"
    case older = "Older"

    init(date: Date?, now: Date, calendar: Calendar) {
        guard let date else { self = .older; return }
        if date >= now.addingTimeInterval(-3600) { self = .pastHour; return }
        if calendar.isDate(date, inSameDayAs: now) { self = .today; return }
        if let week = calendar.dateInterval(of: .weekOfYear, for: now) {
            if week.contains(date) { self = .thisWeek; return }
            if let previous = calendar.date(byAdding: .weekOfYear, value: -1, to: week.start),
               date >= previous, date < week.start { self = .lastWeek; return }
        }
        self = .older
    }
}

struct GroupCacheStatus {
    let next: CacheLifetime?
    let cachedCount: Int
    let itemCount: Int

    var lifetime: CacheLifetime? { cachedCount == itemCount ? next : nil }
}

struct AccessGroup {
    let entries: [CacheEntry]

    var date: Date? { entries.first?.lastAccessedAt }

    func cacheStatus(for duration: Duration, at now: Date) -> GroupCacheStatus {
        let lifetimes = entries.compactMap { $0.lifetime(for: duration, at: now) }
        let next = lifetimes.min { $0.expiration < $1.expiration }
        return GroupCacheStatus(next: next, cachedCount: lifetimes.count, itemCount: entries.count)
    }

    var title: String {
        let parents = entries.map { $0.secret.displayPath.components(separatedBy: " / ").dropLast() }
        var common = Array(parents.first ?? [])
        for path in parents.dropFirst() {
            common = zip(common, path).prefix { $0.0 == $0.1 }.map(\.0)
        }
        let count = "\(entries.count) items"
        let path = common.joined(separator: " / ")
        return path.isEmpty ? count : "\(path) (\(count))"
    }

    static func ordered(_ entries: [String: CacheEntry]) -> [AccessGroup] {
        let recent = entries.values.sorted { left, right in
            let leftAccess = left.lastAccessedAt ?? .distantPast
            let rightAccess = right.lastAccessedAt ?? .distantPast
            if leftAccess != rightAccess { return leftAccess > rightAccess }
            let pathOrder = left.secret.displayPath.localizedStandardCompare(right.secret.displayPath)
            return pathOrder == .orderedSame ? left.secret.id < right.secret.id : pathOrder == .orderedAscending
        }
        func groupID(_ entry: CacheEntry) -> String {
            entry.lastBatchID?.uuidString ?? entry.secret.id
        }
        let groups = Dictionary(grouping: recent, by: groupID)
        var seen: Set<String> = []
        return recent.compactMap { entry in
            let id = groupID(entry)
            guard seen.insert(id).inserted, let members = groups[id] else { return nil }
            return AccessGroup(entries: members)
        }
    }
}
