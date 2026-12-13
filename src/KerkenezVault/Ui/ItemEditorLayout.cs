namespace KerkenezVault.Ui;

public enum EditorHitKind
{
    None = 0,
    CloseX,
    FieldName,
    FieldFolderCycle,
    FieldUsername,
    FieldPassword,
    ToggleRevealPassword,
    GeneratePassword,
    FieldTotp,
    FieldUri,
    FieldNotes,
    ToggleFavorite,
    ToggleReprompt,
    ButtonCancel,
    ButtonSave
}

public sealed record EditorHitRegion(EditorHitKind Kind, TrayRect Bounds);

public sealed class ItemEditorLayout
{
    public const int EditorDipWidth = 376;
    public const int EditorDipHeight = 528;

    public int WidthPx { get; init; }
    public int HeightPx { get; init; }
    public TrayRect HeaderRect { get; init; }
    public TrayRect CloseRect { get; init; }
    public TrayRect NameRect { get; init; }
    public TrayRect FolderRect { get; init; }
    public TrayRect UsernameRect { get; init; }
    public TrayRect PasswordRect { get; init; }
    public TrayRect RevealPasswordRect { get; init; }
    public TrayRect GeneratePasswordRect { get; init; }
    public TrayRect TotpRect { get; init; }
    public TrayRect UriRect { get; init; }
    public TrayRect NotesRect { get; init; }
    public TrayRect FavoriteRect { get; init; }
    public TrayRect RepromptRect { get; init; }
    public TrayRect ErrorRect { get; init; }
    public TrayRect CancelRect { get; init; }
    public TrayRect SaveRect { get; init; }
    public IReadOnlyList<EditorHitRegion> HitRegions { get; init; } = Array.Empty<EditorHitRegion>();

    public EditorHitRegion? HitTest(int px, int py)
    {
        for (int i = HitRegions.Count - 1; i >= 0; i--)
        {
            if (HitRegions[i].Bounds.Contains(px, py)) return HitRegions[i];
        }
        return null;
    }

    public static ItemEditorLayout Build(int dpi)
    {
        int S(int d) => LayoutPrimitives.ScaleDip(d, dpi);

        int w = S(EditorDipWidth);
        int h = S(EditorDipHeight);
        int padX = S(14);
        int innerW = w - padX * 2;
        var hits = new List<EditorHitRegion>(16);

        var headerRect = new TrayRect(0, 0, w, S(44));
        int closeSz = S(28);
        var closeRect = new TrayRect(w - padX - closeSz, (headerRect.Height - closeSz) / 2, closeSz, closeSz);
        hits.Add(new EditorHitRegion(EditorHitKind.CloseX, closeRect));

        int y = headerRect.Bottom + S(12);
        int rowH = S(34);
        int gap = S(8);

        TrayRect AddField(EditorHitKind k, int customH = 0)
        {
            int fh = customH > 0 ? customH : rowH;
            var r = new TrayRect(padX, y, innerW, fh);
            hits.Add(new EditorHitRegion(k, r));
            y += fh + gap;
            return r;
        }

        var nameR = AddField(EditorHitKind.FieldName);
        var folderR = AddField(EditorHitKind.FieldFolderCycle, S(30));
        var userR = AddField(EditorHitKind.FieldUsername);

        // Password row with Show/Hide + Gen pills on the right
        var pwdRow = new TrayRect(padX, y, innerW, rowH);
        int genW = S(44);
        int revW = S(50);
        int pillH = S(24);
        int pillY = y + (rowH - pillH) / 2;
        var genR = new TrayRect(pwdRow.Right - genW - S(4), pillY, genW, pillH);
        var revR = new TrayRect(genR.X - revW - S(4), pillY, revW, pillH);
        var pwdInput = new TrayRect(padX, y, revR.X - padX - S(4), rowH);
        hits.Add(new EditorHitRegion(EditorHitKind.FieldPassword, pwdInput));
        hits.Add(new EditorHitRegion(EditorHitKind.ToggleRevealPassword, revR));
        hits.Add(new EditorHitRegion(EditorHitKind.GeneratePassword, genR));
        y += rowH + gap;

        var totpR = AddField(EditorHitKind.FieldTotp);
        var uriR = AddField(EditorHitKind.FieldUri);
        var notesR = AddField(EditorHitKind.FieldNotes, S(54));

        var favR = AddField(EditorHitKind.ToggleFavorite, S(28));
        var repR = AddField(EditorHitKind.ToggleReprompt, S(28));

        var errR = new TrayRect(padX, y, innerW, S(20));

        int footerH = S(36);
        int fy = h - S(14) - footerH;
        int halfW = (innerW - S(8)) / 2;
        var cancelR = new TrayRect(padX, fy, halfW, footerH);
        var saveR = new TrayRect(cancelR.Right + S(8), fy, innerW - halfW - S(8), footerH);
        hits.Add(new EditorHitRegion(EditorHitKind.ButtonCancel, cancelR));
        hits.Add(new EditorHitRegion(EditorHitKind.ButtonSave, saveR));

        return new ItemEditorLayout
        {
            WidthPx = w,
            HeightPx = h,
            HeaderRect = headerRect,
            CloseRect = closeRect,
            NameRect = nameR,
            FolderRect = folderR,
            UsernameRect = userR,
            PasswordRect = pwdInput,
            RevealPasswordRect = revR,
            GeneratePasswordRect = genR,
            TotpRect = totpR,
            UriRect = uriR,
            NotesRect = notesR,
            FavoriteRect = favR,
            RepromptRect = repR,
            ErrorRect = errR,
            CancelRect = cancelR,
            SaveRect = saveR,
            HitRegions = hits
        };
    }
}
