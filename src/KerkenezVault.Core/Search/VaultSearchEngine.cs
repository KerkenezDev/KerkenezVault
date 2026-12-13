using KerkenezVault.Core.Providers;

namespace KerkenezVault.Core.Search;

public enum VaultFilterMode
{
    All = 0,
    Favorites = 1,
    HasTotp = 2
}

public sealed record FolderOption(string? FolderId, string Name, int Count);

public enum VaultListRowKind
{
    GroupHeader = 0,
    Item = 1
}

public sealed record VaultListRow(
    VaultListRowKind Kind,
    string GroupKey,
    string GroupTitle,
    int GroupCount,
    bool IsCollapsed,
    VaultItemSummary? Item);

/// <summary>
/// Sub-10ms case-insensitive fuzzy/substring search and collapsible folder grouping over VaultMetadataSnapshot.
/// </summary>
public static class VaultSearchEngine
{
    public static List<VaultListRow> BuildRows(
        VaultMetadataSnapshot snapshot,
        string? query,
        IReadOnlySet<string> collapsedGroupKeys)
    {
        var folderMap = new Dictionary<string, string>(snapshot.Folders.Count, StringComparer.Ordinal);
        foreach (var f in snapshot.Folders)
        {
            folderMap[f.Id] = f.Name;
        }

        string q = query?.Trim() ?? string.Empty;
        bool hasQuery = q.Length > 0;

        if (hasQuery)
        {
            var scored = new List<(VaultItemSummary Item, int Score)>(snapshot.Items.Count);
            foreach (var item in snapshot.Items)
            {
                string folderName = item.FolderId is not null && folderMap.TryGetValue(item.FolderId, out var fn)
                    ? fn
                    : string.Empty;
                int score = ScoreItem(item, folderName, q);
                if (score > 0)
                {
                    scored.Add((item, score));
                }
            }

            scored.Sort((a, b) =>
            {
                int cmp = b.Score.CompareTo(a.Score);
                if (cmp != 0) return cmp;
                cmp = b.Item.Favorite.CompareTo(a.Item.Favorite);
                if (cmp != 0) return cmp;
                return string.Compare(a.Item.Name, b.Item.Name, StringComparison.OrdinalIgnoreCase);
            });

            var results = new List<VaultListRow>(scored.Count);
            foreach (var entry in scored)
            {
                results.Add(new VaultListRow(VaultListRowKind.Item, "search", "Search Results", scored.Count, false, entry.Item));
            }
            return results;
        }

        var rows = new List<VaultListRow>(snapshot.Items.Count + snapshot.Folders.Count + 2);

        // 1. Favorites group
        var favs = new List<VaultItemSummary>();
        foreach (var item in snapshot.Items)
        {
            if (item.Favorite) favs.Add(item);
        }
        if (favs.Count > 0)
        {
            favs.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
            const string favKey = "__favorites__";
            bool collapsed = collapsedGroupKeys.Contains(favKey);
            rows.Add(new VaultListRow(VaultListRowKind.GroupHeader, favKey, "Favorites", favs.Count, collapsed, null));
            if (!collapsed)
            {
                foreach (var item in favs)
                {
                    rows.Add(new VaultListRow(VaultListRowKind.Item, favKey, "Favorites", favs.Count, false, item));
                }
            }
        }

        // 2. Folder groups (sorted alphabetically)
        var sortedFolders = new List<VaultFolder>(snapshot.Folders);
        sortedFolders.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));

        foreach (var folder in sortedFolders)
        {
            var folderItems = new List<VaultItemSummary>();
            foreach (var item in snapshot.Items)
            {
                if (string.Equals(item.FolderId, folder.Id, StringComparison.Ordinal))
                {
                    folderItems.Add(item);
                }
            }
            if (folderItems.Count == 0) continue;

            folderItems.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
            string key = $"folder:{folder.Id}";
            bool collapsed = collapsedGroupKeys.Contains(key);
            rows.Add(new VaultListRow(VaultListRowKind.GroupHeader, key, folder.Name, folderItems.Count, collapsed, null));
            if (!collapsed)
            {
                foreach (var item in folderItems)
                {
                    rows.Add(new VaultListRow(VaultListRowKind.Item, key, folder.Name, folderItems.Count, false, item));
                }
            }
        }

        // 3. No Folder group
        var noFolder = new List<VaultItemSummary>();
        foreach (var item in snapshot.Items)
        {
            if (string.IsNullOrEmpty(item.FolderId) || !folderMap.ContainsKey(item.FolderId))
            {
                noFolder.Add(item);
            }
        }
        if (noFolder.Count > 0)
        {
            noFolder.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
            const string nfKey = "__nofolder__";
            bool collapsed = collapsedGroupKeys.Contains(nfKey);
            rows.Add(new VaultListRow(VaultListRowKind.GroupHeader, nfKey, "No Folder", noFolder.Count, collapsed, null));
            if (!collapsed)
            {
                foreach (var item in noFolder)
                {
                    rows.Add(new VaultListRow(VaultListRowKind.Item, nfKey, "No Folder", noFolder.Count, false, item));
                }
            }
        }

        return rows;
    }

    public static IReadOnlyList<FolderOption> BuildFolderOptions(VaultMetadataSnapshot snapshot)
    {
        var list = new List<FolderOption>(snapshot.Folders.Count + 3)
        {
            new(null, "All folders", snapshot.Items.Count)
        };

        int favCount = 0;
        int noFolderCount = 0;
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var item in snapshot.Items)
        {
            if (item.Favorite) favCount++;
            if (string.IsNullOrEmpty(item.FolderId))
            {
                noFolderCount++;
            }
            else
            {
                counts[item.FolderId] = counts.TryGetValue(item.FolderId, out int c) ? c + 1 : 1;
            }
        }

        if (favCount > 0)
        {
            list.Add(new("__favorites__", "Favorites", favCount));
        }

        var sortedFolders = new List<VaultFolder>(snapshot.Folders);
        sortedFolders.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
        foreach (var f in sortedFolders)
        {
            int c = counts.TryGetValue(f.Id, out int v) ? v : 0;
            list.Add(new(f.Id, f.Name, c));
        }

        if (noFolderCount > 0)
        {
            list.Add(new("__nofolder__", "No Folder", noFolderCount));
        }

        return list;
    }

    public static List<VaultItemSummary> BuildFilteredItems(
        VaultMetadataSnapshot snapshot,
        string? query,
        string? selectedFolderId,
        VaultFilterMode filterMode)
    {
        var folderMap = new Dictionary<string, string>(snapshot.Folders.Count, StringComparer.Ordinal);
        foreach (var f in snapshot.Folders)
        {
            folderMap[f.Id] = f.Name;
        }

        string q = query?.Trim() ?? string.Empty;
        bool hasQuery = q.Length > 0;
        var scored = new List<(VaultItemSummary Item, int Score)>(snapshot.Items.Count);

        foreach (var item in snapshot.Items)
        {
            if (filterMode == VaultFilterMode.Favorites && !item.Favorite) continue;
            if (filterMode == VaultFilterMode.HasTotp && !item.HasTotp) continue;

            if (selectedFolderId is not null)
            {
                if (selectedFolderId == "__favorites__")
                {
                    if (!item.Favorite) continue;
                }
                else if (selectedFolderId == "__nofolder__")
                {
                    if (!string.IsNullOrEmpty(item.FolderId) && folderMap.ContainsKey(item.FolderId)) continue;
                }
                else if (!string.Equals(item.FolderId, selectedFolderId, StringComparison.Ordinal))
                {
                    continue;
                }
            }

            if (hasQuery)
            {
                string folderName = item.FolderId is not null && folderMap.TryGetValue(item.FolderId, out var fn)
                    ? fn
                    : string.Empty;
                int s = ScoreItem(item, folderName, q);
                if (s > 0) scored.Add((item, s));
            }
            else
            {
                scored.Add((item, item.Favorite ? 10 : 1));
            }
        }

        scored.Sort((a, b) =>
        {
            if (hasQuery)
            {
                int sc = b.Score.CompareTo(a.Score);
                if (sc != 0) return sc;
            }
            int favCmp = b.Item.Favorite.CompareTo(a.Item.Favorite);
            if (favCmp != 0) return favCmp;
            return string.Compare(a.Item.Name, b.Item.Name, StringComparison.OrdinalIgnoreCase);
        });

        var result = new List<VaultItemSummary>(scored.Count);
        foreach (var s in scored) result.Add(s.Item);
        return result;
    }

    public static int ScoreItem(VaultItemSummary item, string folderName, string query)
    {
        int best = ScoreField(item.Name, query, weight: 4);
        best = Math.Max(best, ScoreField(item.Username, query, weight: 3));
        best = Math.Max(best, ScoreField(ExtractHost(item.PrimaryUri), query, weight: 3));
        best = Math.Max(best, ScoreField(folderName, query, weight: 2));
        return best;
    }

    private static int ScoreField(string text, string query, int weight)
    {
        if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(query)) return 0;

        if (text.StartsWith(query, StringComparison.OrdinalIgnoreCase))
        {
            return 100 * weight;
        }

        int idx = text.IndexOf(query, StringComparison.OrdinalIgnoreCase);
        if (idx >= 0)
        {
            return Math.Max(20, 75 - idx) * weight;
        }

        // Subsequence fuzzy match
        int qi = 0;
        int gaps = 0;
        int prevMatch = -1;
        for (int ti = 0; ti < text.Length && qi < query.Length; ti++)
        {
            if (char.ToLowerInvariant(text[ti]) == char.ToLowerInvariant(query[qi]))
            {
                if (prevMatch >= 0) gaps += (ti - prevMatch - 1);
                prevMatch = ti;
                qi++;
            }
        }

        if (qi == query.Length)
        {
            return Math.Max(5, 35 - gaps) * weight;
        }

        return 0;
    }

    private static string ExtractHost(string uriText)
    {
        if (string.IsNullOrWhiteSpace(uriText)) return string.Empty;
        if (Uri.TryCreate(uriText, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
        {
            return uri.Host;
        }
        return uriText;
    }
}
