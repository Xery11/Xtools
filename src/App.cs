﻿using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;
using XTools;
// ═══════════════════════════════════════════════════════════════════════
//  Xtools —— 一个 exe 干两件事：显示器管理 + 进程管理
//
//  【目录】 根目录只露 exe，其余按用途分文件夹：
//      Xtools.exe          主程序（编译产物，双击运行）
//      src\App.cs          全部源码，就是这个文件
//      scripts\build.ps1   一键编译
//      docs\使用说明.md    面向使用者的说明（不是给维护者看的）
//      data\               运行时数据：程序说明.txt / 游戏目录.txt / 游戏清单.txt
//      logs\Xtools.log     运行日志
//
//  【源码结构】 这个文件按「先底座、后业务」排，三个 namespace：
//      XTools   界面底座：入口 Main、配色 Ui、表格样式 StyleGrid、五个自绘控件
//               （FlatBtn 按钮 / NavItem 导航项 / ToggleSwitch 开关 / CardPanel 卡片 / LogoBox），
//               以及外壳窗口 Shell（顶栏 + 左侧栏 + 两个页面的容器）
//      Mini     显示器管理：SetupAPI 枚举监视器节点、DEVMODE 切分辨率与刷新率
//               （名字沿用旧项目，实际管的就是显示器）
//      ProcMgr  进程管理：WMI 抓进程快照、按 exe 归组成程序、勾选结束、优先级、
//               Game DVR 开关、开机自启项
//
//  业务段要调上面的控件，所以 using XTools 放在文件最顶部（对全文件生效）。
//
//  【编译】 根目录执行：powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
//          脚本等价于（csc 用系统自带 .NET Framework，不用装 SDK）：
//          csc /nologo /target:winexe /out:Xtools.exe /r:System.Management.dll src\App.cs
//
//  【几处刻意为之，动之前先看这里】
//   · Main 先判管理员，非管理员用 runas 自己重启 —— 改显示器、杀进程都要提权。
//   · 单实例用互斥体包住整个 Run：同时开两个会各写一份 游戏目录.txt 互相覆盖。
//   · 进程快照走 WMI（Win32_Process），能拿到路径 / 父进程 / 会话号；
//     WMI 挂了才退 Process.GetProcesses() 兜底，代价是没有路径。
//   · 界面全自绘（不引第三方库、不用系统控件皮肤），细节在 Ui 类和各控件里。
//   · 高 DPI 故意不声明：布局是固定像素，缩放会让表头行高和列宽错位，
//     现在的取舍是「字糊但布局完整」。要改就得把整套布局换成按比例算。
//   · 数据和日志一律放 exe 旁边的 data\ / logs\，只有 exe 在只读位置时
//     才退 %LOCALAPPDATA%\Xtools —— 这样一个文件夹拷走就是完整的一份。
// ═══════════════════════════════════════════════════════════════════════

namespace XTools
{
    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            WindowsPrincipal principal = new WindowsPrincipal(WindowsIdentity.GetCurrent());
            if (!principal.IsInRole(WindowsBuiltInRole.Administrator))
            {
                try
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = Application.ExecutablePath,
                        UseShellExecute = true,
                        Verb = "runas"
                    });
                }
                catch (Exception ex)
                {
                    MessageBox.Show(
                        "这个工具要用管理员权限（读全机进程、结束进程、改显示器都要它）。\r\n"
                        + "刚才提权没成功：" + ex.Message + "\r\n\r\n"
                        + "请右键选「以管理员身份运行」，或在 UAC 弹窗里点「是」。",
                        "需要管理员权限", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                return;
            }

            // 双击两次会起两个实例、各写一份 游戏目录.txt，后写的会把先写的盖掉，所以只允许一个
            bool isFirst;
            using (System.Threading.Mutex only =
                new System.Threading.Mutex(true, "Local\\Xtools.SingleInstance", out isFirst))
            {
                if (!isFirst)
                {
                    MessageBox.Show("Xtools 已经在运行了，去任务栏找一下。", "Xtools",
                        MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }

                Application.ThreadException += delegate(object s, System.Threading.ThreadExceptionEventArgs ev)
                {
                    MessageBox.Show("程序遇到错误：\n" + ev.Exception.Message, "错误",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                };

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new Shell());
            }
        }
    }

    // ============ 当前会话身份：识别"提权后变成别的账户" ============
    internal static class Session
    {
        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)]
        private static extern bool WTSQuerySessionInformation(IntPtr server, int sessionId,
            int infoClass, out IntPtr buffer, out int bytes);
        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr p);

        private const int WTSUserName = 5;

        // 会话里真正登录的那个人（拿不到返回 null）
        public static string LoggedOnUser()
        {
            IntPtr buf; int len;
            if (!WTSQuerySessionInformation(IntPtr.Zero, Process.GetCurrentProcess().SessionId,
                    WTSUserName, out buf, out len)) return null;
            try
            {
                return len <= 1 ? null : Marshal.PtrToStringUni(buf);
            }
            finally { WTSFreeMemory(buf); }
        }

        // true = 进程身份与会话登录用户不是同一个人（典型场景：标准用户输管理员密码提权）
        public static bool DifferentAccount()
        {
            string u = LoggedOnUser();
            return u != null && u.Length > 0
                && !string.Equals(u, Environment.UserName, StringComparison.OrdinalIgnoreCase);
        }
    }

    // ============ 统一外观：配色 / 自绘按钮 / 自绘页签 ============
    internal static class Ui
    {
        // ---- 视觉 token：近白画布 + 唯一紫色强调 + 1px 浅灰描边分层，不靠阴影 ----
        public static readonly Color Canvas = Color.FromArgb(0xFD, 0xFD, 0xFD);
        public static readonly Color Sidebar = Color.FromArgb(0xFA, 0xFA, 0xFA);
        public static readonly Color CardBg = Color.FromArgb(0xFD, 0xFD, 0xFD);
        public static readonly Color CardSoft = Color.FromArgb(0xF9, 0xF8, 0xFC);
        public static readonly Color Accent = Color.FromArgb(0x74, 0x4D, 0xA9);
        public static readonly Color AccentDeep = Color.FromArgb(0x65, 0x41, 0x99);
        public static readonly Color AccentSoft = Color.FromArgb(0xEA, 0xE5, 0xF1);
        public static readonly Color Line = Color.FromArgb(0xEB, 0xEB, 0xEB);
        public static readonly Color LineSoft = Color.FromArgb(0xF2, 0xF2, 0xF2);
        public static readonly Color Text = Color.FromArgb(0x33, 0x33, 0x33);
        public static readonly Color Muted = Color.FromArgb(0x8F, 0x8F, 0x8F);
        public static readonly Color Badge = Color.FromArgb(0xF4, 0xF4, 0xF4);
        public static readonly Color Danger = Color.FromArgb(0xB4, 0x45, 0x3B);
        // 旧名字保留成别名，避免散落各处的引用一起改
        public static readonly Color Blue = Accent;
        public static readonly Color BlueHot = Accent;
        public static readonly Color BlueDown = AccentDeep;
        public static readonly Color SelBack = AccentSoft;

        public static readonly Font FontPageTitle = new Font("Microsoft YaHei UI", 14F, FontStyle.Bold);
        public static readonly Font FontCardTitle = new Font("Microsoft YaHei UI", 9.5F, FontStyle.Bold);
        public static readonly Font FontNav = new Font("Microsoft YaHei UI", 10F);
        public static readonly Font FontNavBold = new Font("Microsoft YaHei UI", 10F, FontStyle.Bold);
        public static readonly Font FontNote = new Font("Microsoft YaHei UI", 8.5F);

        // 卡片正文是透明面板，往上找到真正有颜色的那层，自绘控件才不会画出白块
        public static Color BackOf(Control c)
        {
            Control p = c == null ? null : c.Parent;
            while (p != null)
            {
                if (p.BackColor.A == 255) return p.BackColor;
                p = p.Parent;
            }
            return Canvas;
        }

        public static GraphicsPath Round(Rectangle r, int radius)
        {
            GraphicsPath p = new GraphicsPath();
            if (radius <= 0)
            {
                p.AddRectangle(r);
                return p;
            }
            int d = radius * 2;
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        // 表格统一成扁平样式：无外框、只留淡横线、行高 32、选中浅紫
        public static void StyleGrid(DataGridView g)
        {
            g.BorderStyle = BorderStyle.None;
            g.BackgroundColor = CardBg;
            g.GridColor = LineSoft;
            g.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
            g.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None;
            g.EnableHeadersVisualStyles = false;
            g.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
            g.ColumnHeadersHeight = 38;
            g.RowTemplate.Height = 32;
            g.RowHeadersVisible = false;
            g.AllowUserToResizeRows = false;

            DataGridViewCellStyle hd = g.ColumnHeadersDefaultCellStyle;
            hd.BackColor = Sidebar;
            hd.ForeColor = Text;
            hd.Font = new Font("Microsoft YaHei UI", 8.5F, FontStyle.Bold);
            hd.SelectionBackColor = Sidebar;
            hd.SelectionForeColor = Text;
            hd.Padding = new Padding(12, 0, 8, 0);
            hd.WrapMode = DataGridViewTriState.False;   // 表头永不折行，窄了就省略

            DataGridViewCellStyle cell = g.DefaultCellStyle;
            cell.Padding = new Padding(12, 0, 8, 0);
            cell.WrapMode = DataGridViewTriState.False;
            cell.SelectionBackColor = AccentSoft;
            cell.SelectionForeColor = Text;
            g.AlternatingRowsDefaultCellStyle.BackColor = CardSoft;
        }

        // 卡片：白底 + 1px 描边 + 10px 圆角；头部标题，头部右侧可放操作按钮，正文 Dock Fill
        public static Panel Card(string title, out Panel body, out Panel tools)
        {
            CardPanel card = new CardPanel { Dock = DockStyle.Fill };

            Panel head = new Panel { Dock = DockStyle.Top, Height = 44, BackColor = Color.Transparent };
            Label lb = new Label
            {
                Text = title,
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                Font = FontCardTitle,
                ForeColor = Text,
                Padding = new Padding(18, 0, 0, 0),
                BackColor = Color.Transparent
            };
            tools = new Panel { Dock = DockStyle.Right, Width = 0, BackColor = Color.Transparent };
            head.Controls.Add(lb);
            head.Controls.Add(tools);

            body = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = Color.Transparent,
                Padding = new Padding(18, 10, 18, 14)
            };
            card.Controls.Add(body);
            card.Controls.Add(head);
            return card;
        }
    }

    // 卡片底座：自己画圆角描边，代替"白底 + 阴影"的常见做法
    internal class CardPanel : Panel
    {
        public CardPanel()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Parent != null ? Parent.BackColor : Color.White);

            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            using (GraphicsPath p = Ui.Round(r, 10))
            using (SolidBrush b = new SolidBrush(Ui.CardBg)) g.FillPath(b, p);
            using (GraphicsPath p = Ui.Round(r, 10))
            using (Pen pen = new Pen(Ui.Line, 1)) g.DrawPath(pen, p);
        }
    }

    // 扁平按钮：0=普通 1=主操作 2=危险操作
    internal class FlatBtn : Control
    {
        public int Kind;
        private bool hot;
        private bool down;

        public FlatBtn()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Font = new Font("Microsoft YaHei UI", 9F);
            Cursor = Cursors.Hand;
            Size = new Size(96, 28);
        }

        protected override void OnMouseEnter(EventArgs e) { hot = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hot = false; down = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left) { down = true; Invalidate(); }
            base.OnMouseDown(e);
        }
        protected override void OnMouseUp(MouseEventArgs e) { down = false; Invalidate(); base.OnMouseUp(e); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnTextChanged(EventArgs e) { Invalidate(); base.OnTextChanged(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Ui.BackOf(this));

            Color fill = Ui.CardBg;
            Color border = Ui.Line;
            Color txt = Ui.Text;

            if (!Enabled)
            {
                fill = Ui.CardSoft;
                border = Ui.Line;
                txt = Color.FromArgb(0xBF, 0xBF, 0xBF);
            }
            else if (Kind == 1)
            {
                fill = down ? Ui.AccentDeep : (hot ? Color.FromArgb(0x86, 0x5C, 0xBC) : Ui.AccentDeep);
                border = fill;
                txt = Color.White;
            }
            else if (Kind == 2)
            {
                txt = hot ? Color.FromArgb(0xA6, 0x3B, 0x32) : Ui.Danger;
                border = hot ? Color.FromArgb(0xE2, 0xC4, 0xC0) : Ui.Line;
                fill = down ? Color.FromArgb(0xFA, 0xEE, 0xEC)
                     : (hot ? Color.FromArgb(0xFD, 0xF6, 0xF5) : Ui.CardBg);
            }
            else
            {
                border = hot ? Color.FromArgb(0xDD, 0xDD, 0xDD) : Ui.Line;
                fill = down ? Ui.AccentSoft : (hot ? Ui.CardSoft : Ui.CardBg);
            }

            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            using (GraphicsPath p = Ui.Round(r, 8))
            {
                using (SolidBrush b = new SolidBrush(fill)) g.FillPath(b, p);
                using (Pen pen = new Pen(border, 1)) g.DrawPath(pen, p);
            }

            Rectangle tr = new Rectangle(2, 1, Width - 4, Height - 2);
            TextRenderer.DrawText(g, Text, Font, tr, txt,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter
                | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }
    }

    // 侧栏导航项：选中 = 浅紫胶囊 + 左缘紫条 + 紫字（三重编码），未选中中性灰
    internal class NavItem : Control
    {
        private bool selected;
        private bool hot;

        public int IconKind;   // 0=显示器 1=进程

        public NavItem()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Font = Ui.FontNav;
            Cursor = Cursors.Hand;
            Size = new Size(184, 40);
        }

        public bool Selected
        {
            get { return selected; }
            set { selected = value; Invalidate(); }
        }

        protected override void OnMouseEnter(EventArgs e) { hot = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hot = false; Invalidate(); base.OnMouseLeave(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Ui.BackOf(this));

            Rectangle r = new Rectangle(2, 0, Width - 4, Height - 1);
            if (selected)
            {
                using (GraphicsPath p = Ui.Round(r, 8))
                using (SolidBrush b = new SolidBrush(Ui.AccentSoft)) g.FillPath(b, p);
                using (SolidBrush b = new SolidBrush(Ui.Accent))
                    g.FillRectangle(b, 2, 7, 3, Height - 15);
            }
            else if (hot)
            {
                using (GraphicsPath p = Ui.Round(r, 8))
                using (SolidBrush b = new SolidBrush(Ui.CardSoft)) g.FillPath(b, p);
            }

            DrawIcon(g, selected ? Ui.Accent : Ui.Muted, 16, (Height - 16) / 2);

            Font f = selected ? Ui.FontNavBold : Ui.FontNav;
            Color c = selected ? Ui.Accent : Ui.Text;
            TextRenderer.DrawText(g, Text, f, new Rectangle(42, 0, Width - 50, Height), c,
                TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.NoPrefix);
        }

        private void DrawIcon(Graphics g, Color c, int x, int y)
        {
            using (Pen pen = new Pen(c, 1.4f))
            {
                if (IconKind == 1)
                {
                    g.DrawLine(pen, x, y + 3, x + 15, y + 3);
                    g.DrawLine(pen, x, y + 9, x + 15, y + 9);
                    g.DrawLine(pen, x, y + 15, x + 15, y + 15);
                }
                else
                {
                    g.DrawRectangle(pen, x, y + 2, 15, 10);
                    g.DrawLine(pen, x + 4, y + 15, x + 11, y + 15);
                }
            }
        }
    }

    internal class ToggleSwitch : Control
    {
        private bool on;

        public ToggleSwitch()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Size = new Size(160, 26);
            Cursor = Cursors.Hand;
            TabStop = true;
        }

        public bool Checked
        {
            get { return on; }
            set
            {
                if (on == value) return;
                on = value;
                Invalidate();
                if (CheckedChanged != null) CheckedChanged(this, EventArgs.Empty);
            }
        }

        public event EventHandler CheckedChanged;

        protected override void OnClick(EventArgs e)
        {
            base.OnClick(e);
            Checked = !on;
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter)
            {
                Checked = !on;
                e.Handled = true;
            }
            base.OnKeyDown(e);
        }

        private static GraphicsPath Pill(Rectangle r, int radius)
        {
            GraphicsPath p = new GraphicsPath();
            int d = radius * 2;
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Ui.BackOf(this));

            int h = 20;
            int w = 38;
            int y = (Height - h) / 2;
            Rectangle track = new Rectangle(0, y, w, h);

            Color trackColor = on
                ? (Enabled ? Ui.Accent : Color.FromArgb(0xC9, 0xBE, 0xDC))
                : (Enabled ? Color.FromArgb(0xE2, 0xE2, 0xE7) : Color.FromArgb(0xEE, 0xEE, 0xF1));
            using (GraphicsPath p = Pill(track, h / 2))
            using (SolidBrush b = new SolidBrush(trackColor))
                g.FillPath(b, p);

            int d = h - 4;
            int kx = on ? (w - d - 2) : 2;
            using (SolidBrush b = new SolidBrush(Color.White))
                g.FillEllipse(b, kx, y + 2, d, d);

            Rectangle textRect = new Rectangle(w + 10, 0, Width - w - 10, Height);
            TextRenderer.DrawText(g, Text, Font, textRect,
                Enabled ? ForeColor : Color.FromArgb(0xB8, 0xB8, 0xB8),
                TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.NoPrefix);
        }
    }

    // 左上角标记：紫色圆角方块 + 白色 X
    internal class LogoBox : Control
    {
        public LogoBox()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Size = new Size(26, 26);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Ui.Sidebar);
            using (GraphicsPath p = Ui.Round(new Rectangle(0, 0, 25, 25), 7))
            using (SolidBrush b = new SolidBrush(Ui.Accent)) g.FillPath(b, p);
            TextRenderer.DrawText(g, "X", Ui.FontNavBold, new Rectangle(0, 0, 26, 26), Color.White,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
        }
    }

    // 外壳：顶栏 + 左侧导航 + 内容区，两个界面各自是独立窗体，嵌进来当内容
    internal class Shell : Form
    {
        private Panel pageDisplay;
        private Panel pageProcess;
        private NavItem navDisp;
        private NavItem navProc;

        public Shell()
        {
            Text = "Xtools";
            ShowIcon = false;   // 标题栏保持干净，任务栏仍用 exe 里嵌的那份图标
            try { this.Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
            catch { }
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(1140, 800);
            MinimumSize = new Size(1040, 700);
            Font = new Font("Microsoft YaHei UI", 9F);
            BackColor = Ui.Canvas;

            // ---------- 顶栏 ----------
            Panel header = new Panel { Dock = DockStyle.Top, Height = 54, BackColor = Ui.Sidebar };

            LogoBox logo = new LogoBox();
            logo.SetBounds(18, 14, 26, 26);
            header.Controls.Add(logo);

            Label app = new Label
            {
                Text = "Xtools",
                Font = new Font("Microsoft YaHei UI", 11.5F, FontStyle.Bold),
                ForeColor = Ui.Text,
                BackColor = Color.Transparent
            };
            app.SetBounds(52, 15, 200, 24);
            header.Controls.Add(app);

            header.Controls.Add(new Panel { Dock = DockStyle.Bottom, Height = 1, BackColor = Ui.Line });

            // ---------- 左侧导航 ----------
            Panel side = new Panel { Dock = DockStyle.Left, Width = 208, BackColor = Ui.Sidebar };
            navDisp = new NavItem { Text = "显示器管理", Selected = true, IconKind = 0 };
            navDisp.SetBounds(12, 12, 184, 40);
            navProc = new NavItem { Text = "进程管理", IconKind = 1 };
            navProc.SetBounds(12, 56, 184, 40);
            side.Controls.Add(navDisp);
            side.Controls.Add(navProc);
            side.Controls.Add(new Panel { Dock = DockStyle.Right, Width = 1, BackColor = Ui.Line });

            // ---------- 内容区 ----------
            Panel host = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = Ui.Canvas,
                Padding = new Padding(26, 14, 26, 18)
            };
            pageDisplay = new Panel { Dock = DockStyle.Fill, BackColor = Ui.Canvas };
            pageProcess = new Panel { Dock = DockStyle.Fill, BackColor = Ui.Canvas, Visible = false };
            host.Controls.Add(pageDisplay);
            host.Controls.Add(pageProcess);

            Embed(new Mini.DisplayForm(), pageDisplay);
            Embed(new ProcMgr.ProcessForm(), pageProcess);

            navDisp.Click += delegate { SelectPage(0); };
            navProc.Click += delegate { SelectPage(1); };

            Controls.Add(host);
            Controls.Add(side);
            Controls.Add(header);
        }

        private void SelectPage(int i)
        {
            pageDisplay.Visible = i == 0;
            pageProcess.Visible = i == 1;
            navDisp.Selected = i == 0;
            navProc.Selected = i == 1;
        }

        private static void Embed(Form f, Control page)
        {
            f.TopLevel = false;
            f.FormBorderStyle = FormBorderStyle.None;
            f.Dock = DockStyle.Fill;
            page.Controls.Add(f);
            f.Show();
        }
    }
}

// ═════════════════ 二、Mini：显示器管理 ═════════════════
namespace Mini
{
    // ============ 数据模型（极简，仅承载字段） ============
    internal class Mon
    {
        // prob = -1 表示"没读到状态"，不能用 0（0 是"已启用"）冒充
        public uint dev; public string name; public string loc; public int prob = -1;
    }
    internal class Ad
    {
        public string dev; public string title;

        public override string ToString() { return title; }
    }
    internal class Res
    {
        public int w, h; public List<int> hz = new List<int>();

        public override string ToString() { return w + " x " + h; }
    }

    // ============ 全部 Win32 接口集中处 ============
    internal static class Api
    {
        public const uint PRESENT = 0x2, DIF_CHG = 0x12;
        public const int EN = 1, DIS = 2, GLOBAL = 1;
        public const int DESC = 0, FNAME = 0xC, LOC = 0xD;
        public const int CUR = -1;
        public const uint TEST = 0x2, REG = 0x1;
        public const int OK = 0, BADMODE = -2;
        public const int ACTIVE = 1, ATTACHED = 2, MIRROR = 8, PRIMARY = 4;
        public const int F_BPP = 0x40000, F_W = 0x80000, F_H = 0x100000, F_F = 0x400000;

        [StructLayout(LayoutKind.Sequential)]
        public struct DEVINFO { public int cb; public Guid cls; public uint inst; public IntPtr rsv; }

        [StructLayout(LayoutKind.Sequential)]
        public struct HDR { public int cb; public int fn; }

        [StructLayout(LayoutKind.Sequential)]
        public struct CHG { public HDR hdr; public int state, scope, profile; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct DD
        {
            public int cb;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string str;
            public int flags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string id;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string key;
        }

        // union 区域只放 4 个显示 int，整体 220 字节
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct DM
        {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dev;
            public short spec, drv, size, extra;
            public int fields;
            public int posX, posY, orient, fixedOut;
            public short color, duplex, yres, tt, collate;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string form;
            public short logpx;
            public int bpp, w, h, dflags, freq;
            public int icm1, icm2, media, dither, rs1, rs2, panW, panH;
        }

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, EntryPoint = "SetupDiGetClassDevsW")]
        public static extern IntPtr GetDevs(ref Guid g, IntPtr e, IntPtr w, uint f);
        [DllImport("setupapi.dll", EntryPoint = "SetupDiEnumDeviceInfo")]
        public static extern bool EnumDev(IntPtr h, uint i, ref DEVINFO d);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, EntryPoint = "SetupDiGetDeviceRegistryPropertyW")]
        public static extern bool GetProp(IntPtr h, ref DEVINFO d, int p, ref int t, byte[] b, int n, out int r);
        [DllImport("setupapi.dll", EntryPoint = "SetupDiSetClassInstallParams")]
        public static extern bool SetParams(IntPtr h, ref DEVINFO d, IntPtr p, int n);
        [DllImport("setupapi.dll", EntryPoint = "SetupDiCallClassInstaller")]
        public static extern bool CallInstaller(uint fn, IntPtr h, ref DEVINFO d);
        [DllImport("setupapi.dll", EntryPoint = "SetupDiDestroyDeviceInfoList")]
        public static extern bool Destroy(IntPtr h);

        [DllImport("cfgmgr32.dll", EntryPoint = "CM_Get_DevNode_Status")]
        public static extern int Status(out uint s, out uint p, uint inst, int f);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "EnumDisplayDevicesW")]
        public static extern bool EnumDisp(string d, uint i, ref DD dd, uint f);
        [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "EnumDisplaySettingsW")]
        public static extern bool EnumMode(string d, int i, ref DM m);
        [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "ChangeDisplaySettingsExW")]
        public static extern int SetMode(string d, ref DM m, IntPtr w, uint f, IntPtr p);
        [DllImport("user32.dll")]
        public static extern bool RegisterHotKey(IntPtr h, int id, uint mod, uint key);
        [DllImport("user32.dll")]
        public static extern bool UnregisterHotKey(IntPtr h, int id);
        // EM_SETCUEBANNER：给空输入框加一句灰字提示
        [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW")]
        public static extern IntPtr SendMsg(IntPtr h, int msg, IntPtr wp, string lp);
    }

    // ============ 主窗体：单页，上监视器下模式 ============
    internal class DisplayForm : Form
    {
        private const int HK = 1, WM_HK = 0x312;
        private static readonly Guid MG = new Guid(0x4d36e96e, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18);

        private DataGridView monGrid;
        private SplitContainer split;
        private ComboBox adCb, moreCb;
        private RadioButton[] pin;
        private Res[] pinRes = new Res[3];
        private List<Res> allRes;
        private Label hzState;
        private FlatBtn maxBtn;
        private bool loading;
        private string lastDev; private int lastW, lastH, lastF, lastB;

        public DisplayForm()
        {
            Text = "显示器管理";
            ShowIcon = false; // 隐藏标题栏左侧图标
            ClientSize = new Size(980, 700);
            Font = new Font("Microsoft YaHei UI", 9F);
            BackColor = Ui.Canvas;
            BuildUI();
            Shown += delegate
            {
                BeginInvoke((MethodInvoker)delegate
                {
                    // 上半区跟着监视器卡片的实际高度走，卡片下方留固定 18px 呼吸，不硬占 45%
                    Panel card = monGrid.Parent == null ? null : (Panel)monGrid.Parent.Parent;
                    int want = (card == null ? 200 : card.Height) + 18;
                    split.SplitterDistance = Math.Max(180, Math.Min(want, split.Height - 200));
                });
            };
            Load += OnLoad;
            FormClosing += delegate { Api.UnregisterHotKey(Handle, HK); };
        }

        private void BuildUI()
        {
            // 页面标题：用 Padding 把内容区整体下移，标题与卡片不会再叠在一起
            Padding = new Padding(0, 56, 0, 0);
            Panel top = new Panel { BackColor = Ui.Canvas };
            top.SetBounds(0, 0, ClientSize.Width, 56);
            top.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Label title = new Label
            {
                Text = "显示器管理",
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                Font = Ui.FontPageTitle,
                ForeColor = Ui.Text
            };
            top.Controls.Add(title);
            Controls.Add(top);

            Panel body1;
            Panel body2;
            Panel tools1;
            Panel tools2;
            SplitContainer sc = new SplitContainer
            {
                Dock = DockStyle.Fill,
                Orientation = Orientation.Horizontal,
                SplitterWidth = 10,
                BackColor = Ui.Canvas
            };
            sc.Panel1.BackColor = Ui.Canvas;
            sc.Panel2.BackColor = Ui.Canvas;
            sc.Panel1.Padding = new Padding(0, 0, 0, 4);
            sc.Panel2.Padding = new Padding(0, 4, 0, 0);

            // ---------- 上半：监视器 ----------
            Panel card1 = Ui.Card("监视器", out body1, out tools1);
            card1.Dock = DockStyle.Top;     // 不拉满，按行数收放，剩下的留白
            card1.Height = 200;
            tools1.Width = 238;
            string[] labels = { "刷新", "全禁", "全启" };
            EventHandler[] handlers = { RefreshMon, DisableAll, EnableAll };
            for (int i = 0; i < 3; i++)
            {
                FlatBtn b = new FlatBtn { Text = labels[i], Size = new Size(72, 26) };
                b.SetBounds(i * 78, 9, 72, 26);
                b.Click += handlers[i];
                tools1.Controls.Add(b);
            }

            monGrid = CreateMonGrid();
            body1.Controls.Add(monGrid);
            sc.Panel1.Controls.Add(card1);

            // ---------- 下半：分辨率 + 刷新率 ----------
            Panel card2 = Ui.Card("分辨率 / 刷新率", out body2, out tools2);
            card2.Dock = DockStyle.Top;     // 同样不拉满，底部留白
            card2.Height = 306;

            TableLayoutPanel t = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                BackColor = Color.Transparent,
                ColumnCount = 4,
                RowCount = 6
            };
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 82));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.3F));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.3F));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.4F));
            int[] rh = { 44, 44, 44, 46, 52 };
            for (int i = 0; i < 5; i++) t.RowStyles.Add(new RowStyle(SizeType.Absolute, rh[i]));
            t.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

            Label l1 = new Label { Text = "显示器", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Ui.Muted };
            adCb = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill, Margin = new Padding(0, 8, 0, 8) };
            adCb.SelectedIndexChanged += AdChanged;
            t.Controls.Add(l1, 0, 0);
            t.Controls.Add(adCb, 1, 0);
            t.SetColumnSpan(adCb, 3);

            Label l2 = new Label { Text = "分辨率", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Ui.Muted };
            t.Controls.Add(l2, 0, 1);
            pin = new RadioButton[3];
            for (int i = 0; i < 3; i++)
            {
                pin[i] = new RadioButton { Dock = DockStyle.Fill, Text = " ", ForeColor = Ui.Text };
                pin[i].CheckedChanged += PinChanged;
                t.Controls.Add(pin[i], i + 1, 1);
            }

            Label l3 = new Label { Text = "更多", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Ui.Muted };
            moreCb = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill, Margin = new Padding(0, 8, 0, 8) };
            moreCb.SelectedIndexChanged += MoreChanged;
            t.Controls.Add(l3, 0, 2);
            t.Controls.Add(moreCb, 1, 2);
            t.SetColumnSpan(moreCb, 3);

            Label l4 = new Label { Text = "刷新率", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Ui.Muted };
            hzState = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, Text = "检测中", ForeColor = Ui.Muted };
            maxBtn = new FlatBtn { Text = "提升到最高", Enabled = false };
            maxBtn.Dock = DockStyle.None;
            maxBtn.Width = 132;
            maxBtn.Height = 28;
            maxBtn.Anchor = AnchorStyles.Right;
            maxBtn.Click += MaxRefresh;
            t.Controls.Add(l4, 0, 3);
            t.Controls.Add(hzState, 1, 3);
            t.SetColumnSpan(hzState, 2);
            t.Controls.Add(maxBtn, 3, 3);

            FlatBtn apply = new FlatBtn { Text = "一键更换分辨率", Kind = 1 };
            apply.Width = 180;
            apply.Dock = DockStyle.Right;
            apply.Margin = new Padding(0, 8, 0, 8);
            apply.Click += Apply;
            t.Controls.Add(apply, 3, 4);

            body2.Controls.Add(t);
            sc.Panel2.Controls.Add(card2);

            split = sc;
            Controls.Add(sc);
        }

        private DataGridView CreateMonGrid()
        {
            DataGridView g = new DataGridView
            {
                Dock = DockStyle.Fill,
                AllowUserToAddRows = false,
                AllowUserToDeleteRows = false,
                AllowUserToResizeRows = false,
                RowHeadersVisible = false,
                ReadOnly = true,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect,
                MultiSelect = false
            };
            Ui.StyleGrid(g);

            DataGridViewTextBoxColumn c1 = new DataGridViewTextBoxColumn();
            c1.HeaderText = "名称";
            c1.Width = 340;
            c1.ReadOnly = true;
            c1.SortMode = DataGridViewColumnSortMode.NotSortable;
            g.Columns.Add(c1);

            DataGridViewTextBoxColumn c2 = new DataGridViewTextBoxColumn();
            c2.HeaderText = "位置";
            c2.Width = 180;
            c2.ReadOnly = true;
            c2.SortMode = DataGridViewColumnSortMode.NotSortable;
            g.Columns.Add(c2);

            DataGridViewTextBoxColumn c3 = new DataGridViewTextBoxColumn();
            c3.HeaderText = "状态";
            c3.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
            c3.MinimumWidth = 100;
            c3.ReadOnly = true;
            c3.SortMode = DataGridViewColumnSortMode.NotSortable;
            g.Columns.Add(c3);

            return g;
        }

        // ============ 加载 / 热键 ============
        private void OnLoad(object s, EventArgs e)
        {
            ReloadMon();
            ReloadAd();
            Api.RegisterHotKey(Handle, HK, 0x3, (uint)Keys.R);
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_HK) Emergency();
            base.WndProc(ref m);
        }

        // ============ 监视器逻辑 ============
        private string devErr;      // 枚举失败原因，直接显示到界面上，不静默

        private void ReloadMon()
        {
            monGrid.Rows.Clear();
            devErr = null;
            List<Mon> ms = LoadMons();
            if (ms.Count == 0)
            {
                hzState.Text = devErr != null
                    ? "读不到显示器：" + devErr
                    : "没找到显示器（虚拟机 / 远程会话 / 驱动异常）";
                hzState.ForeColor = Ui.Danger;
                return;
            }
            foreach (Mon m in ms)
            {
                // 状态读不到就显示"未知"，不能默认成"已启用"
                string st = m.prob < 0 ? "状态未知"
                          : (m.prob == 0 ? "已启用"
                          : (m.prob == 22 || m.prob == 29 ? "已停用" : "异常 " + m.prob));
                int i = monGrid.Rows.Add(m.name, m.loc, st);
                monGrid.Rows[i].Tag = m;
                if (m.prob != 0) monGrid.Rows[i].DefaultCellStyle.ForeColor = Color.Gray;
            }
            monGrid.ClearSelection();

            // 卡片高度跟着行数走：只有两台显示器时不留一大片空白
            Panel card = monGrid.Parent == null ? null : (Panel)monGrid.Parent.Parent;
            if (card != null && split != null)
            {
                int need = 44 + 10 + 38 + Math.Max(1, monGrid.Rows.Count) * 32 + 26;
                card.Height = Math.Min(need, Math.Max(140, split.Panel1.Height - 8));
            }
        }

        private List<Mon> LoadMons()
        {
            List<Mon> list = new List<Mon>();
            Guid g = MG;
            IntPtr h = Api.GetDevs(ref g, IntPtr.Zero, IntPtr.Zero, Api.PRESENT);
            if (h == IntPtr.Zero || h == (IntPtr)(-1))
            {
                devErr = "设备枚举失败（没有显示器类设备或权限不足）";
                return list;
            }
            try
            {
                uint i = 0;
                Api.DEVINFO d = new Api.DEVINFO { cb = Marshal.SizeOf(typeof(Api.DEVINFO)) };
                while (Api.EnumDev(h, i, ref d))
                {
                    Mon m = new Mon { dev = d.inst, name = Str(h, ref d, Api.FNAME) ?? Str(h, ref d, Api.DESC) };
                    m.loc = Str(h, ref d, Api.LOC) ?? ("DevInst " + d.inst);
                    uint st, pr;
                    if (Api.Status(out st, out pr, d.inst, 0) == 0) m.prob = (int)pr;
                    list.Add(m);
                    i++;
                }
            }
            finally { Api.Destroy(h); }
            return list;
        }

        private string Str(IntPtr h, ref Api.DEVINFO d, int prop)
        {
            int t = 0, r;
            byte[] buf = new byte[1024];
            if (!Api.GetProp(h, ref d, prop, ref t, buf, buf.Length, out r)) return null;
            string v = System.Text.Encoding.Unicode.GetString(buf);
            int z = v.IndexOf('\0');
            return (z >= 0 ? v.Substring(0, z) : v).Trim();
        }

        private void ChangeState(uint inst, bool enable)
        {
            Guid g = MG;
            IntPtr h = Api.GetDevs(ref g, IntPtr.Zero, IntPtr.Zero, Api.PRESENT);
            try
            {
                uint i = 0;
                Api.DEVINFO d = new Api.DEVINFO { cb = Marshal.SizeOf(typeof(Api.DEVINFO)) };
                bool found = false;
                while (Api.EnumDev(h, i, ref d)) { if (d.inst == inst) { found = true; break; } i++; }
                if (!found) throw new InvalidOperationException("节点已不存在");

                Api.CHG c = new Api.CHG();
                c.hdr = new Api.HDR { cb = Marshal.SizeOf(typeof(Api.HDR)), fn = (int)Api.DIF_CHG };
                c.state = enable ? Api.EN : Api.DIS; c.scope = Api.GLOBAL;
                int n = Marshal.SizeOf(typeof(Api.CHG));
                IntPtr buf = Marshal.AllocHGlobal(n);
                try
                {
                    Marshal.StructureToPtr(c, buf, false);
                    if (!Api.SetParams(h, ref d, buf, n)) throw new InvalidOperationException("SetParams 失败 " + Marshal.GetLastWin32Error());
                    if (!Api.CallInstaller(Api.DIF_CHG, h, ref d)) throw new InvalidOperationException("CallInstaller 失败 " + Marshal.GetLastWin32Error());
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            finally { Api.Destroy(h); }
        }

        private void RefreshMon(object s, EventArgs e) { ReloadMon(); }

        private void DisableAll(object s, EventArgs e)
        {
            List<Mon> all = LoadMons();
            int able = 0;
            foreach (Mon m in all) if (m.prob == 0) able++;

            // 只剩最后一块亮着的屏时禁掉就是黑屏，而热键随程序关闭一起失效，没有恢复手段
            if (able <= 1)
            {
                hzState.Text = "只有一块可用的显示器，禁用后会黑屏且无法恢复，已阻止";
                hzState.ForeColor = Ui.Danger;
                return;
            }

            int failed = 0;
            foreach (Mon m in all)
                if (m.prob == 0)
                    try { ChangeState(m.dev, false); }
                    catch (Exception ex) { failed++; ProcMgr.ProcessForm.LogLine("禁用显示器失败 " + m.name + "：" + ex.Message); }
            ReloadMon();
            if (failed > 0)
            {
                hzState.Text = failed + " 台显示器禁用失败（驱动拒绝或节点已变化）";
                hzState.ForeColor = Ui.Danger;
            }
        }

        private void EnableAll(object s, EventArgs e)
        {
            int failed = 0;
            foreach (Mon m in LoadMons())
                if (m.prob != 0)
                    try { ChangeState(m.dev, true); }
                    catch (Exception ex) { failed++; ProcMgr.ProcessForm.LogLine("启用显示器失败 " + m.name + "：" + ex.Message); }
            ReloadMon();
            if (failed > 0)
            {
                hzState.Text = failed + " 台显示器启用失败";
                hzState.ForeColor = Ui.Danger;
            }
        }

        // ============ 模式逻辑 ============
        private void ReloadAd()
        {
            loading = true;
            adCb.Items.Clear();
            uint i = 0;
            Api.DD dd = new Api.DD { cb = Marshal.SizeOf(typeof(Api.DD)) };
            while (Api.EnumDisp(null, i, ref dd, 0))
            {
                if ((dd.flags & Api.MIRROR) == 0 && (dd.flags & (Api.ACTIVE | Api.ATTACHED)) != 0)
                    adCb.Items.Add(new Ad { dev = dd.name, title = dd.str });
                i++;
                dd = new Api.DD { cb = Marshal.SizeOf(typeof(Api.DD)) };
            }
            loading = false;
            if (adCb.Items.Count > 0) adCb.SelectedIndex = 0;
        }

        private void AdChanged(object s, EventArgs e)
        {
            if (loading) return;
            Ad a = adCb.SelectedItem as Ad;
            if (a == null) return;
            allRes = LoadRes(a.dev);

            if (allRes.Count == 0)
            {
                // 虚拟显示器 / 远程会话 / 驱动异常时枚举不出任何模式，不能让界面在这里崩
                loading = true;
                for (int i = 0; i < 3; i++) { pin[i].Tag = null; pin[i].Text = "—"; pin[i].Enabled = false; }
                moreCb.Items.Clear();
                loading = false;
                hzState.Text = "这块显示适配器读不到可用分辨率";
                hzState.ForeColor = Ui.Danger;
                return;
            }
            for (int i = 0; i < 3; i++) pin[i].Enabled = true;

            // 第一项动态取当前主显示器最高分辨率，文字只显示尺寸，不标注"最高"
            pinRes[0] = allRes[0];
            pinRes[1] = FindRes(1400, 1080);
            pinRes[2] = FindRes(1200, 800);

            loading = true;
            for (int i = 0; i < 3; i++)
            {
                pin[i].Tag = pinRes[i];
                pin[i].Text = pinRes[i].ToString();
            }
            moreCb.Items.Clear();
            HashSet<Res> pinned = new HashSet<Res>(pinRes);
            foreach (Res r in allRes) if (!pinned.Contains(r)) moreCb.Items.Add(r);
            moreCb.SelectedIndex = -1;
            loading = false;

            pin[0].Checked = true;
            UpdateRefreshStatus();
        }

        // 精确匹配失败时，按高度优先、宽度次之的距离选最接近模式
        private Res FindRes(int w, int h)
        {
            foreach (Res r in allRes) if (r.w == w && r.h == h) return r;
            Res best = null; long bd = long.MaxValue;
            foreach (Res r in allRes)
            {
                long d = 2L * Math.Abs(r.h - h) + Math.Abs(r.w - w);
                if (d < bd) { bd = d; best = r; }
            }
            return best;
        }

        private void PinChanged(object s, EventArgs e)
        {
            RadioButton rb = (RadioButton)s;
            if (loading || !rb.Checked) return;
            loading = true;
            moreCb.SelectedIndex = -1;
            loading = false;
        }

        private void MoreChanged(object s, EventArgs e)
        {
            if (loading || moreCb.SelectedItem == null) return;
            loading = true;
            foreach (RadioButton rb in pin) rb.Checked = false;
            loading = false;
        }

        // 基于当前实际模式刷新刷新率状态，不依赖待应用选择
        private void UpdateRefreshStatus()
        {
            Ad a = adCb.SelectedItem as Ad;
            if (a == null) return;
            Api.DM cur = CurMode(a.dev);
            Res r = null;
            foreach (Res x in allRes) if (x.w == cur.w && x.h == cur.h) { r = x; break; }
            int max = (r != null && r.hz.Count > 0) ? r.hz[0] : cur.freq;

            if (cur.freq >= max)
            {
                hzState.Text = "当前 " + cur.freq + "Hz，已是最高";
                hzState.ForeColor = Color.FromArgb(0x3F, 0x7A, 0x4E);
                maxBtn.Enabled = false;
            }
            else
            {
                hzState.Text = "当前 " + cur.freq + "Hz，最高 " + max + "Hz";
                hzState.ForeColor = Ui.Danger;
                maxBtn.Enabled = true;
            }
        }

        private List<Res> LoadRes(string dev)
        {
            Dictionary<string, Res> map = new Dictionary<string, Res>();
            int i = 0;
            Api.DM m = new Api.DM { size = (short)Marshal.SizeOf(typeof(Api.DM)) };
            while (Api.EnumMode(dev, i, ref m))
            {
                if (m.bpp >= 32 && m.freq >= 2)
                {
                    string k = m.w + "x" + m.h;
                    Res r;
                    if (!map.TryGetValue(k, out r)) { r = new Res { w = m.w, h = m.h }; map.Add(k, r); }
                    if (!r.hz.Contains(m.freq)) r.hz.Add(m.freq);
                }
                i++;
                m = new Api.DM { size = (short)Marshal.SizeOf(typeof(Api.DM)) };
            }
            List<Res> list = new List<Res>(map.Values);
            foreach (Res r in list) { r.hz.Sort(); r.hz.Reverse(); }
            list.Sort((x, y) => (long)y.w * y.h > (long)x.w * x.h ? 1 : -1);
            return list;
        }

        private static Api.DM CurMode(string dev)
        {
            Api.DM m = new Api.DM { size = (short)Marshal.SizeOf(typeof(Api.DM)) };
            if (!Api.EnumMode(dev, Api.CUR, ref m)) throw new InvalidOperationException("读取模式失败");
            return m;
        }

        // 统一切换路径：基于当前干净结构只覆盖核心字段
        private int Switch(string dev, int w, int h, int f, int b)
        {
            Api.DM m = CurMode(dev);
            m.extra = 0; m.w = w; m.h = h; m.freq = f; m.bpp = b;
            m.fields = Api.F_W | Api.F_H | Api.F_F | Api.F_BPP;
            int t = Api.SetMode(dev, ref m, IntPtr.Zero, Api.TEST, IntPtr.Zero);
            if (t != Api.OK) return t;
            return Api.SetMode(dev, ref m, IntPtr.Zero, Api.REG, IntPtr.Zero);
        }

        // 记住上一模式，供热键还原
        private void Remember(Api.DM cur)
        {
            lastDev = adCb.SelectedItem != null ? ((Ad)adCb.SelectedItem).dev : null;
            lastW = cur.w; lastH = cur.h; lastF = cur.freq; lastB = cur.bpp;
        }

        // 一键更换分辨率：即时生效，自动采用该分辨率最高刷新率，无确认窗
        private void Apply(object s, EventArgs e)
        {
            Ad a = adCb.SelectedItem as Ad;
            Res r = null;
            foreach (RadioButton rb in pin) if (rb.Checked) { r = (Res)rb.Tag; break; }
            if (r == null) r = moreCb.SelectedItem as Res;
            if (a == null || r == null || r.hz.Count == 0) return;
            int targetHz = r.hz[0];

            Api.DM cur = CurMode(a.dev);
            if (cur.w == r.w && cur.h == r.h && cur.freq == targetHz) return;
            Remember(cur);

            if (Switch(a.dev, r.w, r.h, targetHz, cur.bpp) != Api.OK)
            { MessageBox.Show("不支持该模式"); return; }
            AdChanged(null, EventArgs.Empty);
        }

        // 一键提升当前分辨率下的刷新率到最高，即时生效，无确认窗
        private void MaxRefresh(object s, EventArgs e)
        {
            Ad a = adCb.SelectedItem as Ad;
            if (a == null) return;
            Api.DM cur = CurMode(a.dev);
            Res r = null;
            foreach (Res x in allRes) if (x.w == cur.w && x.h == cur.h) { r = x; break; }
            if (r == null || r.hz.Count == 0) return;
            int max = r.hz[0];
            if (cur.freq >= max) { UpdateRefreshStatus(); return; }
            Remember(cur);

            if (Switch(a.dev, cur.w, cur.h, max, cur.bpp) != Api.OK)
            { MessageBox.Show("切换失败"); return; }
            UpdateRefreshStatus();
        }

        // ============ 紧急恢复（热键，纯内存） ============
        private void Emergency()
        {
            if (lastDev == null) return;
            if (Switch(lastDev, lastW, lastH, lastF, lastB) == Api.OK) UpdateRefreshStatus();
        }
    }
}

// ═════════════════ 三、ProcMgr：进程管理 ═════════════════
namespace ProcMgr
{
    internal class PInfo
    {
        public string Name;
        public int Pid;
        public string Path;
        public long Mem;
        public int Session;
        public int Parent;
    }

    internal class PGroup
    {
        public string Name;
        public List<PInfo> Items = new List<PInfo>();
        public long Mem;
        public string Path;
        public bool MultiPath;          // 同名进程散在不同目录时置位，Path 只留第一个做代表
        public bool Critical;
        public bool Self;
        public bool IsSystem;
        public string Note;
        public string Advice;

        // 界面上显示的路径：真实路径 / 多个路径 / 读不到
        public string PathText
        {
            get
            {
                if (MultiPath) return "多个不同路径";
                if (Path == null) return "（路径不可读，受保护进程）";
                return Path;
            }
        }

        public override string ToString()
        {
            return Name + "　（" + Items.Count + " 个进程，" + (Mem / 1048576.0).ToString("0") + " MB）";
        }
    }

    // 表格行的身份：整行代表一个程序，子行代表这个程序里的某一个进程
    internal class RowRef
    {
        public PGroup Group;
        public PInfo Proc;      // null = 程序行；非 null = 单进程行
    }

    // 要单独结束的某个进程（带所属程序名，杀之前用它复核身份）
    internal class PidRef
    {
        public string Group;
        public int Pid;
    }

    internal static class Sys
    {
        // 结束后会导致系统崩溃或注销的关键进程，一律不执行结束
        public static readonly HashSet<string> CriticalNames =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
                "System", "Idle", "Registry", "Memory Compression",
                "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
                "services.exe", "lsass.exe"
            };

        public static List<PInfo> Snapshot(out string err)
        {
            err = null;
            List<PInfo> list = new List<PInfo>();
            try
            {
                using (ManagementObjectSearcher se = new ManagementObjectSearcher(
                    "SELECT ProcessId,Name,ExecutablePath,WorkingSetSize,ParentProcessId,SessionId FROM Win32_Process"))
                using (ManagementObjectCollection col = se.Get())
                {
                    foreach (ManagementBaseObject b in col)
                    {
                        try
                        {
                            PInfo p = new PInfo();
                            try { p.Pid = Convert.ToInt32(b["ProcessId"]); } catch { continue; }
                            try { p.Name = Convert.ToString(b["Name"]); } catch { }
                            try { p.Path = Convert.ToString(b["ExecutablePath"]); } catch { }
                            try
                            {
                                object ws = b["WorkingSetSize"];
                                p.Mem = ws == null ? 0 : Convert.ToInt64(ws);
                            }
                            catch { p.Mem = 0; }
                            try
                            {
                                object ss = b["SessionId"];
                                p.Session = ss == null ? 0 : Convert.ToInt32(ss);
                            }
                            catch { p.Session = 0; }
                            try
                            {
                                object pp = b["ParentProcessId"];
                                p.Parent = pp == null ? 0 : Convert.ToInt32(pp);
                            }
                            catch { p.Parent = 0; }
                            if (!string.IsNullOrEmpty(p.Name)) list.Add(p);
                        }
                        finally { b.Dispose(); }
                    }
                }
            }
            catch (Exception ex)
            {
                // WMI 服务停用 / 精简系统 / Server Core / 权限不足时，不能让进程页整页空白
                err = "WMI 读不到进程（" + ex.Message + "），已改用系统进程接口";
            }
            if (list.Count == 0)
            {
                list = Fallback();
                if (list.Count > 0 && err == null) err = "WMI 返回空列表，已改用系统进程接口";
            }
            return list;
        }

        // 兜底：WMI 不可用时只拿名字 / PID / 内存 / 会话，路径留空（归属判定仍有名单兜底）
        private static List<PInfo> Fallback()
        {
            List<PInfo> list = new List<PInfo>();
            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    PInfo i = new PInfo();
                    i.Pid = p.Id;
                    // Process.ProcessName 不带 .exe，但 System/Idle 这类伪进程本来就没有后缀
                    string n = p.ProcessName;
                    if (!n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                        && n != "System" && n != "Idle" && n != "Registry"
                        && n != "Memory Compression" && n != "Secure System")
                        n += ".exe";
                    i.Name = n;
                    try { i.Mem = p.WorkingSet64; } catch { i.Mem = 0; }
                    try { i.Session = p.SessionId; } catch { i.Session = -1; }
                    list.Add(i);
                }
                catch { }
                finally { p.Dispose(); }
            }
            return list;
        }

        public static List<PGroup> Group(List<PInfo> procs, int selfPid)
        {
            Dictionary<string, PGroup> map = new Dictionary<string, PGroup>(StringComparer.OrdinalIgnoreCase);
            foreach (PInfo p in procs)
            {
                PGroup g;
                if (!map.TryGetValue(p.Name, out g))
                {
                    g = new PGroup();
                    g.Name = p.Name;
                    map[p.Name] = g;
                }
                g.Items.Add(p);
                g.Mem += p.Mem;
                if (!string.IsNullOrEmpty(p.Path))
                {
                    if (g.Path == null) g.Path = p.Path;
                    else if (!string.Equals(g.Path, p.Path, StringComparison.OrdinalIgnoreCase)) g.MultiPath = true;
                }
                if (p.Pid == selfPid) g.Self = true;
            }
            List<PGroup> res = new List<PGroup>(map.Values);
            foreach (PGroup g in res)
            {
                // 唯一判定源：内置关键名单 ∪ Notes 的 Must 名单
                // 界面着色、分区归属、结束拦截全部读这个字段，不再各判各的
                g.Critical = CriticalNames.Contains(g.Name) || Notes.IsMust(g.Name);
            }
            res.Sort(delegate(PGroup a, PGroup b)
            {
                return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
            });
            return res;
        }
    }

    // 程序的中文用途说明，以及能不能关掉来省内存
    internal static class Notes
    {
        private static readonly Dictionary<string, string> Map =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // 系统必需的进程
        private static readonly HashSet<string> Must =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 常驻系统组件：关掉会丢桌面、输入、搜索、防护等功能
        private static readonly HashSet<string> NoClose =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private static void N(string name, string note) { Map[name.ToLower()] = note; }
        private static void M(string name) { Must.Add(name); }
        private static void K(string name) { NoClose.Add(name); }

        static Notes()
        {
            // ---------- Windows 核心 ----------
            N("System", "Windows 内核（系统进程）");
            N("Registry", "系统注册表（内核）");
            N("Memory Compression", "内存压缩（省物理内存）");
            N("Idle", "CPU 空闲（系统进程）");
            N("Secure System", "安全内核（虚拟化隔离）");
            N("smss.exe", "会话管理（登录基础）");
            N("csrss.exe", "客户端服务子系统");
            N("wininit.exe", "Windows 初始化");
            N("winlogon.exe", "登录与解锁管理");
            N("services.exe", "服务控制管理器");
            N("lsass.exe", "本地安全认证");
            N("LsaIso.exe", "凭据保护（VBS 隔离）");
            N("NgcIso.exe", "密钥隔离服务");
            N("svchost.exe", "系统服务宿主（承载多个服务）");
            N("dwm.exe", "桌面窗口合成（窗口特效）");
            N("explorer.exe", "资源管理器（桌面/任务栏）");
            N("ShellHost.exe", "桌面窗口管理");
            N("sihost.exe", "Shell 基础服务");
            N("taskhostw.exe", "后台任务宿主");
            N("RuntimeBroker.exe", "UWP 权限代理");
            N("ApplicationFrameHost.exe", "UWP 应用窗口框架");
            N("StartMenuExperienceHost.exe", "开始菜单");
            N("ShellExperienceHost.exe", "通知中心/托盘界面");
            N("SearchHost.exe", "任务栏搜索界面");
            N("TextInputHost.exe", "文本输入面板");
            N("TabTip.exe", "触摸键盘");
            N("LogonUI.exe", "登录界面");
            N("ctfmon.exe", "输入法框架");
            N("ChsIME.exe", "微软拼音输入法");
            N("conhost.exe", "命令行窗口宿主");
            N("fontdrvhost.exe", "字体渲染宿主");
            N("audiodg.exe", "音频音效处理");
            N("spoolsv.exe", "打印后台服务");
            N("dllhost.exe", "COM 组件宿主");
            N("WUDFHost.exe", "用户模式驱动框架");
            N("wmiprvse.exe", "WMI 信息查询");
            N("unsecapp.exe", "WMI 回调");
            N("AggregatorHost.exe", "系统组件代理");
            N("wlanext.exe", "无线网络扩展");
            N("smartscreen.exe", "应用信誉检查");
            N("CrossDeviceResume.exe", "跨设备接续（手机接力）");
            N("PushNotificationsLongRunningTask.exe", "推送通知常驻");
            N("DynamicDependencyLifetimeManagerShadow.exe", "运行时生命周期管理");
            N("msedgewebview2.exe", "WebView2 内嵌网页组件");
            N("MicrosoftEdgeUpdate.exe", "Edge 浏览器更新服务");

            // ---------- 安全与更新 ----------
            N("MsMpEng.exe", "Defender 实时防护引擎");
            N("NisSrv.exe", "Defender 网络检测");
            N("MpDefenderCoreService.exe", "Defender 核心服务");
            N("DefenderAiPlatformHost.exe", "Defender AI 检测平台");
            N("DefenderSessionHelper.exe", "Defender 会话助手");
            N("SecurityHealthService.exe", "Windows 安全中心");
            N("SecurityHealthSystray.exe", "安全中心托盘图标");
            N("TrustedInstaller.exe", "系统组件安装器");
            N("TiWorker.exe", "系统更新工作进程");
            N("SearchIndexer.exe", "文件搜索索引服务");
            N("SearchProtocolHost.exe", "搜索索引协议");
            N("SearchFilterHost.exe", "搜索索引筛选");

            // ---------- 驱动与厂商服务 ----------
            N("nvcontainer.exe", "NVIDIA 驱动容器服务");
            N("NVDisplay.Container.exe", "NVIDIA 显示控制服务");
            N("nvsphelper64.exe", "NVIDIA 录屏助手（ShadowPlay）");
            N("NVIDIA Overlay.exe", "NVIDIA 游戏浮层");
            N("IntelAudioService.exe", "Intel 音频驱动服务");
            N("ipf_helper.exe", "Intel 平台框架助手");
            N("ipf_uf.exe", "Intel 平台框架");
            N("jhi_service.exe", "Intel 安全驱动服务");
            N("OneApp.IGCC.WinService.exe", "Intel 显卡控制中心服务");
            N("SenaryAudioApp.Svc.exe", "音频驱动服务");
            N("Nahimic3.exe", "Nahimic 音效面板");
            N("NahimicService.exe", "Nahimic 音效服务");
            N("NahimicSvc32.exe", "Nahimic 音效服务（32 位）");
            N("NahimicSvc64.exe", "Nahimic 音效服务（64 位）");
            N("NahimicAPO4Volume.exe", "Nahimic 音量控制");
            N("wallpaperservice64.exe", "壁纸引擎后台服务");
            N("logi_lamparray_service.AMD64.exe", "罗技灯光服务");
            N("WMIRegistrationService.exe", "主板 WMI 注册服务");
            N("vmnat.exe", "VMware NAT 网络服务");
            N("vmnetdhcp.exe", "VMware DHCP 服务");
            N("vmware-authd.exe", "VMware 授权服务");
            N("vmware-usbarbitrator64.exe", "VMware USB 设备服务");
            N("GCUBridge.exe", "机械革命控制中心服务");
            N("GCUService.exe", "机械革命控制中心服务");
            N("OSDTpDetect.exe", "屏幕触控检测");
            N("KNA Audio.exe", "KNA 音频驱动");

            // ---------- 第三方常用 ----------
            N("Doubao.exe", "豆包 AI 助手");
            N("aha_doctor.exe", "豆包诊断修复组件");
            N("file_utils_host.exe", "豆包文件服务组件");
            N("DynamicDependencyLifetimeManagerShadow.exe", "WinAppRuntime 生命周期");
            N("AFMediaBar.exe", "桌面媒体工具条");
            N("QQMusic.exe", "QQ 音乐");
            N("qmbrowser.exe", "QQ 音乐内置浏览器");
            N("QMWeiyun.exe", "QQ 音乐微云组件");
            N("WeChatAppEx.exe", "微信小程序运行环境");
            N("WeChat.exe", "微信");
            N("Weixin.exe", "微信");
            N("QQ.exe", "QQ");
            N("QQNT.exe", "QQ（新版）");
            N("TIM.exe", "TIM 办公版 QQ");
            N("GameViewer.exe", "网易 UU 远程（主程序）");
            N("GameViewerServer.exe", "网易 UU 远程服务端");
            N("GameViewerHealthd.exe", "网易 UU 远程监测");
            N("GameViewerService.exe", "网易 UU 远程后台服务");
            N("crashpad_handler.exe", "崩溃上报组件（第三方附属）");
            N("L-Mechrevo.exe", "机械革命控制中心");
            N("pwsh.exe", "PowerShell 命令行");
            N("powershell.exe", "PowerShell 命令行");
            N("cmd.exe", "命令提示符");
            N("WindowsTerminal.exe", "Windows 终端");
            N("python.exe", "Python 解释器");
            N("pythonw.exe", "Python 后台脚本");
            N("java.exe", "Java 程序");
            N("javaw.exe", "Java 程序（无黑框）");
            N("node.exe", "Node.js 进程");
            N("chrome.exe", "谷歌 Chrome 浏览器");
            N("msedge.exe", "微软 Edge 浏览器");
            N("firefox.exe", "火狐浏览器");
            N("Code.exe", "VS Code 编辑器");
            N("devenv.exe", "Visual Studio");
            N("idea64.exe", "IntelliJ IDEA");
            N("pycharm64.exe", "PyCharm");
            N("webstorm64.exe", "WebStorm");
            N("clion64.exe", "CLion");
            N("goland64.exe", "GoLand");
            N("notepad.exe", "记事本");
            N("notepad++.exe", "Notepad++ 编辑器");
            N("wps.exe", "WPS 文字");
            N("et.exe", "WPS 表格");
            N("wpp.exe", "WPS 演示");
            N("wpscloudsvr.exe", "WPS 云文档服务");
            N("WINWORD.EXE", "Word 文档");
            N("EXCEL.EXE", "Excel 表格");
            N("POWERPNT.EXE", "PowerPoint 演示");
            N("OUTLOOK.EXE", "Outlook 邮件");
            N("ONENOTE.EXE", "OneNote 笔记");
            N("wemeetapp.exe", "腾讯会议");
            N("DingTalk.exe", "钉钉");
            N("WXWork.exe", "企业微信");
            N("Feishu.exe", "飞书");
            N("Lark.exe", "飞书（国际版）");
            N("ms-teams.exe", "Teams 会议");
            N("Zoom.exe", "Zoom 会议");
            N("Steam.exe", "Steam 游戏平台");
            N("steamwebhelper.exe", "Steam 内置网页");
            N("WeGame.exe", "WeGame 游戏平台");
            N("EpicGamesLauncher.exe", "Epic 游戏平台");
            N("Battle.net.exe", "战网客户端");
            N("wallpaper64.exe", "壁纸引擎（动态壁纸）");
            N("Thunder.exe", "迅雷下载");
            N("ThunderPlatform.exe", "迅雷后台组件");
            N("BaiduNetdisk.exe", "百度网盘");
            N("aDrive.exe", "阿里云盘");
            N("OneDrive.exe", "OneDrive 云盘");
            N("nutstore.exe", "坚果云同步");
            N("Everything.exe", "Everything 文件搜索");
            N("7zFM.exe", "7-Zip 压缩工具");
            N("WinRAR.exe", "WinRAR 压缩工具");
            N("Bandizip.exe", "Bandizip 压缩工具");
            N("IDMan.exe", "IDM 下载器");
            N("PotPlayerMini64.exe", "PotPlayer 播放器");
            N("vlc.exe", "VLC 播放器");
            N("cloudmusic.exe", "网易云音乐");
            N("Photoshop.exe", "Photoshop 图像处理");
            N("Illustrator.exe", "Illustrator 矢量绘图");
            N("Adobe Premiere Pro.exe", "Premiere 视频剪辑");
            N("AfterFX.exe", "After Effects 特效");
            N("JianyingPro.exe", "剪映视频剪辑");
            N("Snipaste.exe", "Snipaste 截图工具");
            N("mstsc.exe", "远程桌面连接");
            N("AnyDesk.exe", "AnyDesk 远程控制");
            N("ToDesk.exe", "ToDesk 远程控制");
            N("SunloginClient.exe", "向日葵远程控制");
            N("vmware.exe", "VMware 虚拟机界面");
            N("vmware-vmx.exe", "VMware 虚拟机运行");
            N("VirtualBox.exe", "VirtualBox 虚拟机");
            N("Docker Desktop.exe", "Docker 容器平台");
            N("nginx.exe", "Nginx Web 服务");
            N("mysqld.exe", "MySQL 数据库");
            N("redis-server.exe", "Redis 缓存服务");
            N("sqlservr.exe", "SQL Server 数据库");
            N("mongod.exe", "MongoDB 数据库");
            N("wechatdevtools.exe", "微信开发者工具");
            N("clash-verge.exe", "Clash 代理客户端");
            N("v2rayN.exe", "v2rayN 代理客户端");
            N("HipsMain.exe", "火绒安全主程序");
            N("HipsTray.exe", "火绒安全托盘");
            N("QQPCMgr.exe", "腾讯电脑管家");
            N("360Safe.exe", "360 安全卫士");
            N("360tray.exe", "360 安全卫士托盘");
            N("OfficeClickToRun.exe", "Office 更新服务");
            N("MSOSYNC.EXE", "Office 文档同步");
            N("哔哩哔哩.exe", "哔哩哔哩客户端");

            // ---------- 系统必需（不允许结束） ----------
            M("System"); M("Registry"); M("Memory Compression"); M("Idle");
            M("Secure System"); M("smss.exe"); M("csrss.exe"); M("wininit.exe");
            M("winlogon.exe"); M("services.exe"); M("lsass.exe"); M("LsaIso.exe");
            M("NgcIso.exe"); M("svchost.exe"); M("dwm.exe");

            // ---------- 不建议关（关了系统功能受影响） ----------
            K("explorer.exe"); K("ShellHost.exe"); K("sihost.exe"); K("taskhostw.exe");
            K("RuntimeBroker.exe"); K("ApplicationFrameHost.exe"); K("StartMenuExperienceHost.exe");
            K("ShellExperienceHost.exe"); K("SearchHost.exe"); K("TextInputHost.exe");
            K("TabTip.exe"); K("LogonUI.exe"); K("ctfmon.exe"); K("ChsIME.exe");
            K("conhost.exe"); K("fontdrvhost.exe"); K("audiodg.exe"); K("spoolsv.exe");
            K("dllhost.exe"); K("WUDFHost.exe"); K("wmiprvse.exe"); K("unsecapp.exe");
            K("AggregatorHost.exe"); K("wlanext.exe"); K("smartscreen.exe");
            K("CrossDeviceResume.exe"); K("PushNotificationsLongRunningTask.exe");
            K("DynamicDependencyLifetimeManagerShadow.exe"); K("msedgewebview2.exe");
            K("MsMpEng.exe"); K("NisSrv.exe"); K("MpDefenderCoreService.exe");
            K("DefenderAiPlatformHost.exe"); K("DefenderSessionHelper.exe");
            K("SecurityHealthService.exe"); K("SecurityHealthSystray.exe");
            K("TrustedInstaller.exe"); K("TiWorker.exe"); K("SearchIndexer.exe");
            K("SearchProtocolHost.exe"); K("SearchFilterHost.exe");

            LoadOverrides();
        }

        // 外部说明文件覆盖条数，仅供启动日志排查用
        internal static int OverrideCount;

        // 程序说明.txt：一行一条「程序名<TAB>中文说明」，# 开头为注释。
        // 先读 exe 根目录那份（可以随包带一份通用说明），再读 data\ 那份（用户自己改的覆盖前者）。
        // 两份都没有就完全用内置的 130 条；文件写坏一两行只影响那一行。
        private static void LoadOverrides()
        {
            int n = 0;
            string shared = System.IO.Path.Combine(ProcessForm.RootDir(), "程序说明.txt");
            n += ReadOverrideFile(shared);
            string userFile = System.IO.Path.Combine(ProcessForm.DataDir(), "程序说明.txt");
            if (!string.Equals(userFile, shared, StringComparison.OrdinalIgnoreCase))
                n += ReadOverrideFile(userFile);
            OverrideCount = n;
        }

        private static int ReadOverrideFile(string p)
        {
            try
            {
                if (!File.Exists(p)) return 0;
                int n = 0;
                foreach (string raw in File.ReadAllLines(p, Encoding.UTF8))
                {
                    string s = raw.Trim();
                    if (s.Length == 0 || s[0] == '#') continue;
                    int tab = s.IndexOf('\t');
                    if (tab <= 0) continue;              // 没有制表符 → 不是有效记录，跳过
                    string k = s.Substring(0, tab).Trim();
                    string v = s.Substring(tab + 1).Trim();
                    if (k.Length == 0 || v.Length == 0) continue;
                    Map[k.ToLower()] = v;
                    n++;
                }
                return n;
            }
            catch { return 0; }
        }

        public static bool IsMust(string name)
        {
            return Must.Contains(name) || CriticalNameCheck(name);
        }

        public static bool IsNoClose(string name)
        {
            return NoClose.Contains(name);
        }

        private static bool CriticalNameCheck(string name)
        {
            return Sys.CriticalNames.Contains(name);
        }

        public static string Note(PGroup g, string winDir)
        {
            string note;
            if (Map.TryGetValue(g.Name, out note)) return note;
            if (g.Path != null && g.Path.StartsWith(winDir, StringComparison.OrdinalIgnoreCase))
                return "Windows 系统组件";
            if (g.MultiPath)
                return "系统/第三方组件";
            return "第三方程序";
        }

        public static string Advice(PGroup g)
        {
            if (g.Self) return "本程序";
            if (g.Critical) return "系统必需";
            if (Must.Contains(g.Name)) return "系统必需";
            if (NoClose.Contains(g.Name)) return "不建议关";
            return "可关";
        }
    }
    internal class GameEntry
    {
        public string Exe;
        public string Path;
        public string CnName;
        public string Root;     // 来自哪次添加的目录
    }

    internal class GameOption
    {
        public string Label;
        public string Root;
        public List<GameEntry> Entries = new List<GameEntry>();
        public List<PGroup> Groups = new List<PGroup>();

        public GameOption(string label) { Label = label; }

        public bool Running { get { return Groups.Count > 0; } }

        public int Rank
        {
            get
            {
                int r = -9999;
                foreach (GameEntry e in Entries) r = Math.Max(r, RankOf(e));
                return r;
            }
        }

        public int ProcCount
        {
            get
            {
                int c = 0;
                foreach (PGroup g in Groups) c += g.Items.Count;
                return c;
            }
        }

        public double MemMB
        {
            get
            {
                long m = 0;
                foreach (PGroup g in Groups) m += g.Mem;
                return m / 1048576.0;
            }
        }

        // 越像游戏本体的排越前
        public static int RankOf(GameEntry e)
        {
            string p = e.Path.ToLower();
            string n = e.Exe.ToLower();
            int s = 0;
            if (p.IndexOf("\\binaries\\win64\\", StringComparison.Ordinal) >= 0) s += 100;
            if (n.IndexOf("-shipping", StringComparison.Ordinal) >= 0) s += 40;
            if (p.IndexOf("\\bin\\x64\\", StringComparison.Ordinal) >= 0) s += 40;
            if (p.IndexOf("\\bin\\", StringComparison.Ordinal) >= 0) s += 15;
            if (p.IndexOf("engine", StringComparison.Ordinal) >= 0) s -= 50;
            return s;
        }


        public override string ToString()
        {
            if (Groups.Count == 0) return Label + "　（未运行）";
            return Label + "　（" + ProcCount + " 个进程，" + MemMB.ToString("0") + " MB）";
        }
    }

    // 一条开机自启项
    internal class AutoItem
    {
        public string Name;      // 项名（注册表值名 / 启动文件夹里的文件名）
        public string Cmd;       // 实际要跑的命令或文件路径
        public string Where;     // 来源，例如"当前用户·注册表"
        public string ApprSub;   // StartupApproved 下的子键：Run / Run32 / StartupFolder
        public bool Machine;     // true = 所有用户（写在 HKLM）
        public bool Enabled;     // 现在是不是启用状态
    }

    // 只读枚举 + 只改 Windows 自己的"启动批准"记录；不删、不改原始注册表值和文件，随时可逆
    internal static class AutoStart
    {
        private const string RunSub = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string ApprRoot =
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

        public static List<AutoItem> List(out string err)
        {
            List<AutoItem> res = new List<AutoItem>();
            List<string> errs = new List<string>();

            try { ReadRun(RegistryHive.CurrentUser, RegistryView.Default, false, "当前用户·注册表", "Run", res); }
            catch (Exception ex) { errs.Add("当前用户注册表：" + ex.Message); }

            try { ReadRun(RegistryHive.LocalMachine, RegistryView.Default, true, "所有用户·注册表", "Run", res); }
            catch (Exception ex) { errs.Add("所有用户注册表：" + ex.Message); }

            try { ReadRun(RegistryHive.LocalMachine, RegistryView.Registry32, true, "所有用户·32 位", "Run32", res); }
            catch (Exception ex) { errs.Add("32 位注册表：" + ex.Message); }

            try
            {
                ReadFolder(Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                    RegistryHive.CurrentUser, false, "当前用户·启动文件夹", "StartupFolder", res);
            }
            catch (Exception ex) { errs.Add("当前用户启动文件夹：" + ex.Message); }

            try
            {
                ReadFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
                    RegistryHive.LocalMachine, true, "所有用户·启动文件夹", "StartupFolder", res);
            }
            catch (Exception ex) { errs.Add("所有用户启动文件夹：" + ex.Message); }

            res.Sort(delegate(AutoItem a, AutoItem b)
            {
                int c = string.Compare(a.Where, b.Where, StringComparison.Ordinal);
                return c != 0 ? c : string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
            });

            err = errs.Count == 0 ? null : string.Join("；", errs.ToArray());
            return res;
        }

        private static void ReadRun(RegistryHive hive, RegistryView view, bool machine,
            string where, string apprSub, List<AutoItem> into)
        {
            using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view))
            using (RegistryKey run = baseKey.OpenSubKey(RunSub))
            {
                if (run == null) return;
                foreach (string name in run.GetValueNames())
                {
                    if (name.Length == 0) continue;
                    object v = run.GetValue(name);
                    AutoItem it = new AutoItem();
                    it.Name = name;
                    it.Cmd = v == null ? "" : v.ToString();
                    it.Where = where;
                    it.ApprSub = apprSub;
                    it.Machine = machine;
                    it.Enabled = IsEnabled(hive, apprSub, name);
                    into.Add(it);
                }
            }
        }

        private static void ReadFolder(string dir, RegistryHive hive, bool machine,
            string where, string apprSub, List<AutoItem> into)
        {
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return;
            foreach (string f in Directory.GetFiles(dir))
            {
                string ext = Path.GetExtension(f).ToLowerInvariant();
                if (ext != ".lnk" && ext != ".url" && ext != ".exe"
                    && ext != ".bat" && ext != ".cmd") continue;

                AutoItem it = new AutoItem();
                it.Name = Path.GetFileName(f);
                it.Cmd = f;
                it.Where = where;
                it.ApprSub = apprSub;
                it.Machine = machine;
                it.Enabled = IsEnabled(hive, apprSub, it.Name);
                into.Add(it);
            }
        }

        // 值与任务管理器一致：首字节 2 = 启用，3 = 关闭；没有这条记录就按启用算
        private static bool IsEnabled(RegistryHive hive, string apprSub, string name)
        {
            using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
            using (RegistryKey k = baseKey.OpenSubKey(ApprRoot + "\\" + apprSub))
            {
                if (k == null) return true;
                byte[] b = k.GetValue(name) as byte[];
                if (b == null || b.Length == 0) return true;
                return b[0] == 2;
            }
        }

        public static bool SetEnabled(AutoItem it, bool on, out string msg)
        {
            msg = null;
            // 标准用户输管理员密码提权时，HKCU 是那个管理员账户的，改了也不是给自己用
            if (Session.DifferentAccount())
            {
                msg = "当前是以另一个账户运行的，改这里只会动到那个账户的开机自启，已阻止";
                return false;
            }
            RegistryHive hive = it.Machine ? RegistryHive.LocalMachine : RegistryHive.CurrentUser;
            string path = ApprRoot + "\\" + it.ApprSub;

            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey k = baseKey.CreateSubKey(path))
                {
                    if (k == null) { msg = "打不开启动项记录（" + it.Where + "）"; return false; }
                    byte[] data = new byte[12];
                    data[0] = (byte)(on ? 2 : 3);
                    k.SetValue(it.Name, data, RegistryValueKind.Binary);
                }
                it.Enabled = on;
                ProcessForm.LogLine("启动项 " + (on ? "启用" : "关闭") + "：" + it.Where + " / " + it.Name);
                return true;
            }
            catch (UnauthorizedAccessException)
            {
                msg = "没有权限改这一项（" + it.Where + "），请右键以管理员身份运行";
                ProcessForm.LogLine("启动项没权限：" + it.Where + " / " + it.Name);
            }
            catch (Exception ex)
            {
                msg = "改不了：" + ex.Message;
                ProcessForm.LogLine("启动项写入失败 " + it.Name + " -> "
                    + ex.GetType().Name + ": " + ex.Message);
            }
            return false;
        }
    }

    // 开机自启项窗口：一行一项，右侧一个开关
    internal class AutoForm : Form
    {
        private Label lbHead;
        private Label lbTip;
        private FlowLayoutPanel list;
        private Timer tTip;
        private List<AutoItem> items = new List<AutoItem>();

        public AutoForm()
        {
            Text = "开机自启项";
            ClientSize = new Size(820, 620);
            MinimumSize = new Size(640, 440);
            StartPosition = FormStartPosition.CenterParent;
            ShowIcon = false;
            Font = new Font("Microsoft YaHei UI", 9F);
            BackColor = Color.White;

            lbHead = new Label();
            lbHead.SetBounds(16, 12, 640, 24);
            lbHead.Font = new Font("Microsoft YaHei UI", 10F, FontStyle.Bold);
            lbHead.ForeColor = Color.FromArgb(40, 60, 100);
            Controls.Add(lbHead);

            FlatBtn btnReload = new FlatBtn();
            btnReload.Text = "刷新";
            btnReload.SetBounds(722, 12, 82, 27);
            btnReload.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnReload.Click += delegate { Reload(); };
            Controls.Add(btnReload);

            list = new FlowLayoutPanel();
            list.SetBounds(8, 44, 804, 538);
            list.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            list.FlowDirection = FlowDirection.TopDown;
            list.WrapContents = false;
            list.AutoScroll = true;
            list.BackColor = Color.White;
            list.ClientSizeChanged += delegate { FitRows(); };
            Controls.Add(list);

            lbTip = new Label();
            lbTip.SetBounds(16, 592, 788, 22);
            lbTip.Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(lbTip);

            tTip = new Timer();
            tTip.Interval = 5000;
            tTip.Tick += delegate { tTip.Stop(); lbTip.Text = ""; };

            Resize += delegate { FitRows(); };
            Reload();
        }

        private void Reload()
        {
            Cursor = Cursors.WaitCursor;
            try
            {
                list.SuspendLayout();
                while (list.Controls.Count > 0) list.Controls[0].Dispose();

                string err;
                items = AutoStart.List(out err);
                foreach (AutoItem it in items) list.Controls.Add(BuildRow(it));

                UpdateHead();
                FitRows();
                lbTip.Text = err ?? "";
                lbTip.ForeColor = Color.FromArgb(150, 90, 0);
                list.ResumeLayout();
            }
            finally { Cursor = Cursors.Default; }
        }

        private void UpdateHead()
        {
            int off = 0;
            foreach (AutoItem it in items) if (!it.Enabled) off++;
            lbHead.Text = "开机自启项 " + items.Count + " 个，其中已关闭 " + off + " 个";
            if (Session.DifferentAccount())
                lbHead.Text += "　（当前以另一个账户运行，开关已禁用）";
        }

        private void FitRows()
        {
            int w = Math.Max(560, list.ClientSize.Width - 6);
            foreach (Control c in list.Controls) c.Width = w;
        }

        private Control BuildRow(AutoItem it)
        {
            Panel row = new Panel();
            row.Height = 46;
            row.Width = Math.Max(560, list.ClientSize.Width - 6);
            row.Margin = new Padding(0, 0, 0, 1);
            row.BackColor = Color.FromArgb(250, 250, 251);

            Label lbName = new Label();
            lbName.Text = it.Name;
            lbName.SetBounds(14, 5, row.Width - 170, 20);
            lbName.Font = new Font("Microsoft YaHei UI", 9.5F, FontStyle.Bold);
            lbName.ForeColor = Color.FromArgb(30, 30, 30);
            lbName.AutoEllipsis = true;
            lbName.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            row.Controls.Add(lbName);

            Label lbCmd = new Label();
            lbCmd.Text = it.Cmd;
            lbCmd.SetBounds(14, 24, row.Width - 170, 18);
            lbCmd.ForeColor = Color.FromArgb(110, 110, 110);
            lbCmd.AutoEllipsis = true;
            lbCmd.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            row.Controls.Add(lbCmd);

            ToggleSwitch tg = new ToggleSwitch();
            tg.SetBounds(row.Width - 132, 10, 118, 26);
            tg.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            tg.Text = it.Enabled ? "已启用" : "已关闭";
            tg.ForeColor = it.Enabled ? Color.FromArgb(0, 110, 60) : Color.FromArgb(140, 140, 140);
            tg.Tag = "0";
            tg.Checked = it.Enabled;          // 先设状态，事件在之后才挂，避免打开窗口就写注册表
            tg.CheckedChanged += delegate
            {
                if ((string)tg.Tag == "1") return;
                bool on = tg.Checked;
                string msg;
                if (AutoStart.SetEnabled(it, on, out msg))
                {
                    tg.Text = on ? "已启用" : "已关闭";
                    tg.ForeColor = on ? Color.FromArgb(0, 110, 60) : Color.FromArgb(140, 140, 140);
                    Say("已" + (on ? "启用" : "关闭") + "：" + it.Name, true);
                    UpdateHead();
                }
                else
                {
                    tg.Tag = "1";
                    tg.Checked = !on;         // 写失败就把开关拨回去，界面不骗人
                    tg.Tag = "0";
                    Say(msg, false);
                }
            };
            row.Controls.Add(tg);
            return row;
        }

        private void Say(string text, bool good)
        {
            lbTip.Text = text;
            lbTip.ForeColor = good ? Color.FromArgb(0, 110, 60) : Color.FromArgb(178, 34, 34);
            tTip.Stop();
            tTip.Start();
        }
    }


    internal class ProcessForm : Form
    {
        private DataGridView gvSys;
        private DataGridView gvUser;
        private Label lbSysTitle;
        private Label lbUserTitle;
        private TextBox tbSearch;
        private FlatBtn btnRefresh;
        private FlatBtn btnKill;
        private Label lbInfo;
        private Timer tMsg;
        private ToggleSwitch chkShowSys;
        private FlatBtn btnAuto;
        private ComboBox cmbGame;
        private FlatBtn btnAddGame;
        private ToggleSwitch tglBoost;
        private ToggleSwitch chkDvr;
        private TableLayoutPanel tlp;
        private ToolTip tip = new ToolTip();
        private Timer tFilter;      // 搜索防抖：连续输入只在停手后过滤一次

        private List<string> gameDirs = new List<string>();
        private List<GameEntry> gameEntries = new List<GameEntry>();
        private Dictionary<string, string> gameNameByExe =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private HashSet<string> ignoredPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private bool boostLoading;

        private List<PGroup> groups = new List<PGroup>();
        private HashSet<string> checkedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // 单进程勾选：PID → 所属程序名
        private Dictionary<int, string> checkedPids = new Dictionary<int, string>();
        // 已经展开的程序（刷新后保持展开状态）
        private HashSet<string> expandedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private int selfPid;
        private bool loading;
        private bool filling;
        private bool loggedSnapshot;
        private string winDir;
        private int selfSession;

        public ProcessForm()
        {
            selfPid = Process.GetCurrentProcess().Id;
            selfSession = Process.GetCurrentProcess().SessionId;
            winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            Text = "进程管理";
            ShowIcon = false;
            ClientSize = new Size(1140, 800);
            MinimumSize = new Size(1000, 640);
            Font = new Font("Microsoft YaHei UI", 9F);
            BackColor = Ui.Canvas;
            StartPosition = FormStartPosition.CenterScreen;
            DataDir();              // 定好数据目录（顺带把老版本留在 AppData 里的数据搬过来）
            LoadGameConfig();
            BuildUI();
            Load += delegate
            {
                RefreshList(true);
                if (needRescan) RescanGamesAsync(null);
            };
        }

        private bool needRescan;


        private void BuildUI()
        {
            Label title = new Label
            {
                Text = "进程管理",
                Font = Ui.FontPageTitle,
                ForeColor = Ui.Text,
                BackColor = Color.Transparent
            };
            title.SetBounds(0, 4, 320, 34);
            Controls.Add(title);

            tbSearch = new TextBox();
            tbSearch.SetBounds(0, 48, 240, 28);
            tbSearch.BorderStyle = BorderStyle.FixedSingle;
            tip.SetToolTip(tbSearch, "输入程序名、说明或进程名，停手后自动过滤");
            // 空框里放一句灰字，用户才知道这里能搜什么
            tbSearch.HandleCreated += delegate
            {
                Mini.Api.SendMsg(tbSearch.Handle, 0x1501, (IntPtr)1, "搜索程序、说明或路径");
            };
            tbSearch.TextChanged += delegate
            {
                // 每敲一个字就整表重建，200+ 程序时会明显卡顿；停手 200ms 再过滤一次
                if (tFilter == null)
                {
                    tFilter = new Timer();
                    tFilter.Interval = 200;
                    tFilter.Tick += delegate { tFilter.Stop(); FillList(); };
                }
                tFilter.Stop();
                tFilter.Start();
            };
            Controls.Add(tbSearch);

            btnRefresh = new FlatBtn();
            btnRefresh.Text = "刷新";
            btnRefresh.SetBounds(248, 48, 68, 28);
            btnRefresh.Click += delegate { RefreshList(true); };
            Controls.Add(btnRefresh);

            btnKill = new FlatBtn();
            btnKill.Text = "结束所选";
            btnKill.SetBounds(324, 48, 176, 28);
            btnKill.Kind = 2;
            btnKill.Click += KillSelected;
            Controls.Add(btnKill);

            lbInfo = new Label();
            lbInfo.SetBounds(508, 51, 371, 24);
            lbInfo.TextAlign = ContentAlignment.MiddleRight;
            lbInfo.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            lbInfo.Text = "正在读取进程…";
            lbInfo.ForeColor = Ui.Muted;
            Controls.Add(lbInfo);

            Label lbG = new Label();
            lbG.Text = "程序";
            lbG.SetBounds(0, 88, 44, 22);
            lbG.ForeColor = Ui.Muted;
            Controls.Add(lbG);

            cmbGame = new ComboBox();
            cmbGame.SetBounds(44, 84, 194, 28);
            cmbGame.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbGame.DropDownHeight = 300;
            cmbGame.SelectedIndexChanged += delegate { SyncBoostSwitch(); };
            cmbGame.MouseUp += delegate(object s, MouseEventArgs e)
            {
                if (e.Button == MouseButtons.Right) ShowOptionMenu();
            };
            Controls.Add(cmbGame);

            btnAddGame = new FlatBtn();
            btnAddGame.Text = "添加目录";
            btnAddGame.SetBounds(246, 84, 100, 28);
            btnAddGame.Click += AddGameDir;
            btnAddGame.MouseUp += AddGameDirMenu;
            Controls.Add(btnAddGame);
            tip.SetToolTip(btnAddGame, "选一个目录后自动识别其中的程序；右键可删除已登记的目录");

            tglBoost = new ToggleSwitch();
            tglBoost.Text = "提高优先级";
            tglBoost.SetBounds(354, 84, 136, 26);
            tglBoost.CheckedChanged += delegate { ApplyBoost(); };
            Controls.Add(tglBoost);

            chkDvr = new ToggleSwitch();
            chkDvr.Text = "关闭全屏优化";
            chkDvr.SetBounds(498, 84, 162, 26);
            chkDvr.CheckedChanged += delegate { ApplyDvr(); };
            Controls.Add(chkDvr);
            tip.SetToolTip(chkDvr, "关掉 Game DVR 的全屏优化，避免某些游戏被强制独占全屏；随时可以关回去");

            chkShowSys = new ToggleSwitch();
            chkShowSys.Text = "显示系统程序";
            chkShowSys.SetBounds(668, 84, 128, 26);
            chkShowSys.CheckedChanged += delegate { ApplySysVisible(); };
            Controls.Add(chkShowSys);

            btnAuto = new FlatBtn();
            btnAuto.Text = "启动项";
            btnAuto.SetBounds(802, 84, 77, 28);
            btnAuto.Click += delegate
            {
                using (AutoForm f = new AutoForm()) f.ShowDialog(this);
            };
            tip.SetToolTip(btnAuto, "看哪些程序会随开机自动启动，并可以逐个关掉");
            Controls.Add(btnAuto);

            Panel cardBody;
            Panel cardTools;
            Panel card = Ui.Card("程序与进程", out cardBody, out cardTools);
            card.SetBounds(0, 126, ClientSize.Width, ClientSize.Height - 126);
            card.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(card);

            tlp = new TableLayoutPanel();
            tlp.Dock = DockStyle.Fill;
            tlp.ColumnCount = 1;
            tlp.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            tlp.RowCount = 2;
            tlp.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            tlp.RowStyles.Add(new RowStyle(SizeType.Absolute, 0));
            tlp.Margin = new Padding(0);
            tlp.Padding = new Padding(0);
            cardBody.Controls.Add(tlp);

            Panel pUser = new Panel();
            pUser.Dock = DockStyle.Fill;
            pUser.Margin = new Padding(0);
            tlp.Controls.Add(pUser, 0, 0);

            lbUserTitle = new Label();
            lbUserTitle.Dock = DockStyle.Top;
            lbUserTitle.Height = 28;
            lbUserTitle.Font = new Font("Microsoft YaHei UI", 9.5F, FontStyle.Bold);
            lbUserTitle.ForeColor = Ui.Text;
            lbUserTitle.Padding = new Padding(2, 0, 0, 0);
            pUser.Controls.Add(lbUserTitle);

            gvUser = CreateGrid();
            gvUser.Dock = DockStyle.Fill;
            pUser.Controls.Add(gvUser);
            gvUser.BringToFront();

            Panel pSys = new Panel();
            pSys.Dock = DockStyle.Fill;
            pSys.Margin = new Padding(0);
            tlp.Controls.Add(pSys, 0, 1);

            lbSysTitle = new Label();
            lbSysTitle.Dock = DockStyle.Top;
            lbSysTitle.Height = 28;
            lbSysTitle.Font = new Font("Microsoft YaHei UI", 9.5F, FontStyle.Bold);
            lbSysTitle.ForeColor = Ui.Text;
            lbSysTitle.Padding = new Padding(2, 0, 0, 0);
            pSys.Controls.Add(lbSysTitle);

            gvSys = CreateGrid();
            gvSys.Dock = DockStyle.Fill;
            pSys.Controls.Add(gvSys);
            gvSys.BringToFront();

            lbSysTitle.Visible = false;
            gvSys.Visible = false;

            tMsg = new Timer();
            tMsg.Interval = 4000;
            tMsg.Tick += delegate
            {
                tMsg.Stop();
                lbInfo.ForeColor = Ui.Text;
                UpdateCount();
            };

            LoadDvrState();
        }

        private void ApplySysVisible()
        {
            bool show = chkShowSys.Checked;
            tlp.RowStyles[1].Height = show ? 340 : 0;
            lbSysTitle.Visible = show;
            gvSys.Visible = show;
            tlp.PerformLayout();
        }

        private DataGridView CreateGrid()
        {
            DataGridView grid = new DataGridView();
            grid.AllowUserToAddRows = false;
            grid.AllowUserToDeleteRows = false;
            grid.AllowUserToResizeRows = false;
            grid.RowHeadersVisible = false;
            grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            grid.MultiSelect = true;
            grid.BackgroundColor = Color.White;
            Ui.StyleGrid(grid);


            DataGridViewCheckBoxColumn colCheck = new DataGridViewCheckBoxColumn();
            colCheck.HeaderText = "";
            colCheck.Width = 46;
            colCheck.SortMode = DataGridViewColumnSortMode.NotSortable;
            colCheck.Resizable = DataGridViewTriState.False;
            // 全局单元格有左右边距，勾选框列必须清掉，否则列宽被吃光、方框画不出来
            colCheck.DefaultCellStyle.Padding = new Padding(0);
            colCheck.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleCenter;
            grid.Columns.Add(colCheck);

            // 全部按权重铺满：窗口拉宽拉窄都不会溢出、不会出横向滚动条
            AddFillColumn(grid, "说明", 24, DataGridViewContentAlignment.MiddleLeft);
            AddFillColumn(grid, "程序", 16, DataGridViewContentAlignment.MiddleLeft);
            AddFillColumn(grid, "进程", 8, DataGridViewContentAlignment.MiddleCenter);
            AddFillColumn(grid, "内存", 10, DataGridViewContentAlignment.MiddleRight);
            AddFillColumn(grid, "状态", 8, DataGridViewContentAlignment.MiddleLeft);
            AddFillColumn(grid, "建议", 14, DataGridViewContentAlignment.MiddleLeft);
            AddFillColumn(grid, "路径", 20, DataGridViewContentAlignment.MiddleLeft);
            AddTextColumn(grid, "PID", 80);

            grid.CurrentCellDirtyStateChanged += delegate(object s, EventArgs e)
            {
                if (grid.IsCurrentCellDirty)
                    grid.CommitEdit(DataGridViewDataErrorContexts.Commit);
            };
            grid.CellValueChanged += OnCellValueChanged;
            grid.CellClick += OnCellClick;
            grid.CellPainting += OnGridPaint;               // 勾选列的表头自己画一个三态方框
            grid.ColumnHeaderMouseClick += OnHeadClick;     // 点表头方框 = 全选 / 全不选可关的程序
            return grid;
        }

        private void AddFillColumn(DataGridView grid, string header, int weight,
            DataGridViewContentAlignment align)
        {
            DataGridViewTextBoxColumn col = new DataGridViewTextBoxColumn();
            col.HeaderText = header;
            col.ReadOnly = true;
            col.SortMode = DataGridViewColumnSortMode.NotSortable;
            col.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
            col.FillWeight = weight;
            col.MinimumWidth = 54;
            col.DefaultCellStyle.Alignment = align;
            grid.Columns.Add(col);
        }

        private void AddTextColumn(DataGridView grid, string header, int width)
        {
            AddTextColumn(grid, header, width, DataGridViewContentAlignment.MiddleLeft);
        }

        private void AddTextColumn(DataGridView grid, string header, int width,
            DataGridViewContentAlignment align)
        {
            DataGridViewTextBoxColumn col = new DataGridViewTextBoxColumn();
            col.HeaderText = header;
            col.Width = width;
            col.ReadOnly = true;
            col.SortMode = DataGridViewColumnSortMode.NotSortable;
            col.DefaultCellStyle.Alignment = align;
            grid.Columns.Add(col);
        }

        private void OnCellValueChanged(object s, DataGridViewCellEventArgs e)
        {
            if (filling) return;
            DataGridView grid = (DataGridView)s;
            if (e.RowIndex < 0 || e.ColumnIndex != 0) return;
            RowRef rr = grid.Rows[e.RowIndex].Tag as RowRef;
            if (rr == null) return;
            bool on = Convert.ToBoolean(grid.Rows[e.RowIndex].Cells[0].Value);

            if (rr.Proc != null)
            {
                // 子行：只勾这一个进程
                if (on) checkedPids[rr.Proc.Pid] = rr.Group.Name;
                else checkedPids.Remove(rr.Proc.Pid);
            }
            else
            {
                // 程序行：整个程序全部进程
                if (on) checkedNames.Add(rr.Group.Name);
                else checkedNames.Remove(rr.Group.Name);
            }
            UpdateCount();
        }

        // 点“程序”列展开 / 收起着这个程序的进程明细
        private void OnCellClick(object s, DataGridViewCellEventArgs e)
        {
            if (filling || e.RowIndex < 0 || e.ColumnIndex != 2) return;
            DataGridView grid = (DataGridView)s;
            RowRef rr = grid.Rows[e.RowIndex].Tag as RowRef;
            if (rr == null || rr.Proc != null) return;      // 子行不响应
            if (rr.Group.Items.Count <= 1) return;          // 只有一个进程，没得展开

            string name = rr.Group.Name;
            if (!expandedNames.Remove(name)) expandedNames.Add(name);
            FillList();
        }

        // 表头方框三态：-1 没得选 / 0 全没勾 / 1 全勾 / 2 勾了一部分
        private int HeadState(DataGridView grid)
        {
            int on = 0, all = 0;
            foreach (DataGridViewRow row in grid.Rows)
            {
                RowRef rr = row.Tag as RowRef;
                if (rr == null || rr.Proc != null) continue;
                if (rr.Group.Advice != "可关") continue;    // 受保护 / 不建议关的不参与批量勾选
                all++;
                if (Convert.ToBoolean(row.Cells[0].Value)) on++;
            }
            if (all == 0) return -1;
            if (on == 0) return 0;
            return on == all ? 1 : 2;
        }

        private void OnGridPaint(object s, DataGridViewCellPaintingEventArgs e)
        {
            if (e.RowIndex != -1 || e.ColumnIndex != 0 || e.Graphics == null) return;
            DataGridView grid = (DataGridView)s;
            using (SolidBrush back = new SolidBrush(Ui.Sidebar))
                e.Graphics.FillRectangle(back, e.CellBounds);
            int st = HeadState(grid);
            if (st >= 0)
            {
                Rectangle box = new Rectangle(
                    e.CellBounds.X + (e.CellBounds.Width - 14) / 2,
                    e.CellBounds.Y + (e.CellBounds.Height - 14) / 2, 14, 14);
                using (Pen edge = new Pen(Color.FromArgb(200, 200, 200)))
                using (SolidBrush fill = new SolidBrush(Color.White))
                using (Pen mark = new Pen(Ui.Accent, 1.6f))
                using (SolidBrush solid = new SolidBrush(Ui.Accent))
                {
                    e.Graphics.FillRectangle(fill, box);
                    e.Graphics.DrawRectangle(edge, box);
                    if (st == 1)
                    {
                        e.Graphics.DrawLine(mark, box.X + 3, box.Y + 7, box.X + 6, box.Y + 11);
                        e.Graphics.DrawLine(mark, box.X + 6, box.Y + 11, box.X + 11, box.Y + 4);
                    }
                    else if (st == 2)
                    {
                        e.Graphics.FillRectangle(solid, box.X + 4, box.Y + 6, 6, 2);
                    }
                }
            }
            e.Handled = true;
        }

        private void OnHeadClick(object s, DataGridViewCellMouseEventArgs e)
        {
            if (e.ColumnIndex != 0) return;
            DataGridView grid = (DataGridView)s;
            int st = HeadState(grid);
            if (st < 0) return;
            bool target = st != 1;              // 已全勾就全不勾，否则全勾

            filling = true;
            try
            {
                foreach (DataGridViewRow row in grid.Rows)
                {
                    RowRef rr = row.Tag as RowRef;
                    if (rr == null || rr.Proc != null) continue;
                    if (rr.Group.Advice != "可关") continue;
                    row.Cells[0].Value = target;
                    if (target) checkedNames.Add(rr.Group.Name);
                    else checkedNames.Remove(rr.Group.Name);
                }
                if (!target) checkedPids.Clear();
            }
            finally { filling = false; }

            grid.Invalidate();
            UpdateCount();
        }

        private void RefreshList(bool showError)
        {
            if (loading || scanning) return;
            loading = true;
            Cursor = Cursors.WaitCursor;
            Update();
            try
            {
                string err;
                List<PInfo> ps = Sys.Snapshot(out err);
                // 多用户同时登录（远程桌面 / 切换用户）时，别人会话里的进程不算"这台机器正在运行的程序"
                int dropped = 0;
                List<PInfo> keep = new List<PInfo>(ps.Count);
                foreach (PInfo p in ps)
                {
                    if (p.Session == 0 || p.Session == selfSession || p.Session < 0) keep.Add(p);
                    else dropped++;
                }
                ps = keep;
                if (err != null && showError) ShowTip("部分进程信息读不到：" + err);
                else if (dropped > 0) LogLine("已略过其它登录会话的进程 " + dropped + " 个");
                if (ps.Count > 0) groups = Sys.Group(ps, selfPid);
                else ShowTip("这次没读到进程列表，稍后点「刷新」再试");
                FillList();
            }
            finally
            {
                Cursor = Cursors.Default;
                loading = false;
            }
        }

        private bool IsSystemGroup(PGroup g)
        {
            if (g.Critical) return true;
            foreach (PInfo p in g.Items)
                if (p.Session == 0) return true;
            // winDir 取不到时不能直接 StartsWith：空串的 StartsWith 恒真，会把所有程序判成系统
            if (winDir != null && winDir.Length > 0 && g.Path != null
                && g.Path.StartsWith(winDir, StringComparison.OrdinalIgnoreCase)) return true;
            // 路径读不到（受保护进程）且属于系统组件名单，归入系统软件
            bool noPath = g.Path == null;
            if (noPath && (Notes.IsMust(g.Name) || Notes.IsNoClose(g.Name))) return true;
            return false;
        }

        private void FillList()
        {
            string kw = tbSearch.Text.Trim();
            filling = true;
            gvSys.SuspendLayout();
            gvUser.SuspendLayout();
            gvSys.Rows.Clear();
            gvUser.Rows.Clear();

            int sysProgs = 0, sysProcs = 0, userProgs = 0, userProcs = 0;

            foreach (PGroup g in groups)
            {
                g.IsSystem = IsSystemGroup(g);
                string gameName;
                if (gameNameByExe.TryGetValue(g.Name, out gameName))
                    g.Note = gameName + "（游戏）";
                else
                    g.Note = Notes.Note(g, winDir);
                g.Advice = Notes.Advice(g);

                if (kw.Length > 0)
                {
                    bool hit = g.Name.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!hit && g.Note.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0) hit = true;
                    if (!hit && g.Path != null)
                        hit = g.Path.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!hit) continue;
                }

                string state;
                if (g.Self) state = "本程序";
                else if (g.Critical) state = "受保护";
                else if (g.Items[0].Session == 0) state = "系统";
                else state = "正常";

                DataGridView grid = g.IsSystem ? gvSys : gvUser;
                bool many = g.Items.Count > 1;
                bool exp = many && expandedNames.Contains(g.Name);
                string dispName = (many ? (exp ? "▾ " : "▸ ") : "") + g.Name;

                int idx = grid.Rows.Add(new object[] {
                    checkedNames.Contains(g.Name),
                    g.Note,
                    dispName,
                    g.Items.Count.ToString(),
                    (g.Mem / 1048576.0).ToString("0.0"),
                    state,
                    g.Advice,
                    g.PathText,
                    PidText(g)
                });
                DataGridViewRow row = grid.Rows[idx];
                row.Tag = new RowRef { Group = g };
                row.Cells[7].ToolTipText = g.PathText;
                if (g.Critical || g.Self)
                    row.DefaultCellStyle.ForeColor = Color.Gray;
                // 建议文字统一在这里上一次色，顺带避免重复调用 Advice 属性
                string adv = g.Advice;
                if (adv == "可关")
                    row.Cells[6].Style.ForeColor = Color.FromArgb(0, 110, 60);
                else if (adv == "不建议关")
                    row.Cells[6].Style.ForeColor = Color.FromArgb(150, 90, 0);
                else
                    row.Cells[6].Style.ForeColor = Color.FromArgb(150, 30, 30);

                // 展开状态下，把这个程序的每个进程单独列一行，可逐个勾选
                if (exp)
                {
                    int seq = 0;
                    foreach (PInfo p in g.Items)
                    {
                        seq++;
                        int sub = grid.Rows.Add(new object[] {
                            checkedPids.ContainsKey(p.Pid),
                            "　└ 第 " + seq + " 个进程",
                            "",
                            "1",
                            (p.Mem / 1048576.0).ToString("0.0"),
                            state,
                            "",
                            string.IsNullOrEmpty(p.Path) ? g.PathText : p.Path,
                            p.Pid.ToString()
                        });
                        DataGridViewRow sr = grid.Rows[sub];
                        sr.Tag = new RowRef { Group = g, Proc = p };
                        sr.DefaultCellStyle.BackColor = Color.FromArgb(246, 248, 250);
                        sr.DefaultCellStyle.ForeColor = (g.Critical || g.Self)
                            ? Color.Gray : Color.FromArgb(70, 70, 70);
                        sr.Cells[1].Style.ForeColor = Color.FromArgb(120, 120, 120);
                        sr.Cells[7].ToolTipText = sr.Cells[7].Value as string;
                        sr.Cells[8].Style.ForeColor = Color.FromArgb(110, 110, 110);
                    }
                }

                if (g.IsSystem) { sysProgs++; sysProcs += g.Items.Count; }
                else { userProgs++; userProcs += g.Items.Count; }
            }

            gvSys.ResumeLayout();
            gvUser.ResumeLayout();
            gvSys.ClearSelection();
            gvUser.ClearSelection();
            filling = false;

            lbSysTitle.Text = "系统软件　" + sysProgs + " 个程序 / " + sysProcs + " 个进程";
            lbUserTitle.Text = "第三方程序　" + userProgs + " 个程序 / " + userProcs + " 个进程";
            FillGameCombo();
            UpdateCount();

            if (!loggedSnapshot)
            {
                loggedSnapshot = true;
                int crit = 0;
                StringBuilder nm = new StringBuilder();
                foreach (PGroup gg in groups)
                {
                    if (!gg.Critical) continue;
                    crit++;
                    if (crit <= 12) nm.Append(gg.Name + " ");
                }
                LogLine("扫描完成：程序 " + groups.Count + " 个，进程 " + (sysProcs + userProcs)
                    + " 个，受保护 " + crit + " 个，说明覆盖 " + Notes.OverrideCount
                    + " 条：" + nm.ToString().Trim());
            }
        }

        // ---------- 游戏目录登记 ----------
        private void FillGameCombo()
        {
            GameOption keep = cmbGame.SelectedItem as GameOption;
            string keepLabel = keep == null ? null : keep.Label;

            List<GameOption> list = new List<GameOption>();
            Dictionary<string, GameOption> byRoot =
                new Dictionary<string, GameOption>(StringComparer.OrdinalIgnoreCase);
            foreach (GameEntry e in gameEntries)
            {
                string root = e.Root;
                if (root == null)
                {
                    try { root = System.IO.Path.GetDirectoryName(e.Path); }
                    catch { root = ""; }
                }
                GameOption o;
                if (!byRoot.TryGetValue(root, out o))
                {
                    o = new GameOption("");
                    o.Root = root;
                    byRoot[root] = o;
                    list.Add(o);
                }
                o.Entries.Add(e);
                PGroup g = FindGroup(e.Exe);
                if (g != null) o.Groups.Add(g);
            }
            foreach (GameOption o in list) o.Label = PickLabel(o, o.Root);

            list.Sort(delegate(GameOption a, GameOption b)
            {
                int ar = a.Running ? 1 : 0;
                int br = b.Running ? 1 : 0;
                if (ar != br) return br - ar;
                return b.Rank - a.Rank;
            });

            cmbGame.BeginUpdate();
            cmbGame.Items.Clear();
            foreach (GameOption o in list)
                cmbGame.Items.Add(o);
            cmbGame.EndUpdate();

            if (keepLabel != null)
            {
                for (int i = 0; i < cmbGame.Items.Count; i++)
                {
                    GameOption o = (GameOption)cmbGame.Items[i];
                    if (string.Equals(o.Label, keepLabel, StringComparison.OrdinalIgnoreCase))
                    {
                        cmbGame.SelectedIndex = i;
                        SyncBoostSwitch();
                        return;
                    }
                }
            }
            if (cmbGame.Items.Count > 0 && cmbGame.SelectedIndex < 0)
                cmbGame.SelectedIndex = 0;
            SyncBoostSwitch();
        }

        // 一个目录识别出的东西合成为一个程序，名字优先用干净的中文名
        private static string PickLabel(GameOption o, string root)
        {
            string[] tails = { "登录器", "启动器", "客户端", "启动程序", "反作弊", "游戏平台",
                               "平台", "助手", "组件", "服务", "中心" };
            string best = null;
            int bestScore = -1;

            foreach (GameEntry e in o.Entries)
            {
                string raw = e.CnName == null ? "" : e.CnName.Trim();
                if (raw.Length == 0) continue;

                string clean = raw;
                foreach (string t in tails)
                {
                    if (clean.Length > t.Length && clean.EndsWith(t, StringComparison.Ordinal))
                    {
                        clean = clean.Substring(0, clean.Length - t.Length).Trim();
                        break;
                    }
                }

                int score = 0;
                if (IsAllCjk(clean)) score += 4;
                else if (HasCjk(clean)) score += 2;
                if (GameOption.RankOf(e) > 0) score += 1;

                if (best == null || score > bestScore
                    || (score == bestScore && clean.Length < best.Length))
                {
                    best = clean;
                    bestScore = score;
                }
            }
            if (best != null && best.Length > 0) return best;

            string dirName = "";
            if (root != null && root.Length > 0)
            {
                try { dirName = System.IO.Path.GetFileName(root.TrimEnd('\\')); }
                catch { dirName = ""; }
            }
            if (dirName.Length > 0) return dirName;

            GameEntry top = null;
            foreach (GameEntry e in o.Entries)
                if (top == null || GameOption.RankOf(e) > GameOption.RankOf(top)) top = e;
            return top == null ? "未命名程序" : top.CnName.Trim();
        }

        private static bool IsAllCjk(string s)
        {
            if (s.Length == 0) return false;
            foreach (char c in s)
                if (c < '\u4e00' || c > '\u9fff') return false;
            return true;
        }

        private PGroup FindGroup(string exe)
        {
            foreach (PGroup g in groups)
                if (string.Equals(g.Name, exe, StringComparison.OrdinalIgnoreCase))
                    return g;
            return null;
        }

        private void SyncBoostSwitch()
        {
            GameOption opt = cmbGame.SelectedItem as GameOption;
            bool high = false;
            if (opt != null)
            {
                foreach (PGroup pg in opt.Groups)
                {
                    foreach (PInfo p in pg.Items)
                    {
                        try
                        {
                            using (Process pr = Process.GetProcessById(p.Pid))
                            {
                                if (pr.PriorityClass == ProcessPriorityClass.High) { high = true; break; }
                            }
                        }
                        catch { }
                    }
                    if (high) break;
                }
            }
            boostLoading = true;
            tglBoost.Checked = high;
            boostLoading = false;
        }

        private void ApplyBoost()
        {
            if (boostLoading) return;
            GameOption opt = cmbGame.SelectedItem as GameOption;
            if (opt == null)
            {
                boostLoading = true; tglBoost.Checked = false; boostLoading = false;
                ShowTip("还没有登记程序，先点「添加程序目录」选一个安装目录");
                return;
            }
            if (opt.Groups.Count == 0)
            {
                boostLoading = true; tglBoost.Checked = false; boostLoading = false;
                ShowTip(opt.Label + " 当前没有运行，先启动它再操作");
                return;
            }
            bool high = tglBoost.Checked;
            int ok = 0, fail = 0;
            foreach (PGroup pg in opt.Groups)
            foreach (PInfo p in pg.Items)
            {
                try
                {
                    using (Process pr = Process.GetProcessById(p.Pid))
                    {
                        pr.PriorityClass = high ? ProcessPriorityClass.High : ProcessPriorityClass.Normal;
                        ok++;
                    }
                }
                catch { fail++; }
            }
            ShowTip(opt.Label + "：已" + (high ? "提升 " : "恢复 ") + ok + " 个进程"
                + (fail > 0 ? "，失败 " + fail + " 个" : ""));
        }

        private void UpdateGameNotes()
        {
            // 游戏说明直接落在列表里，重绘一次即可
            FillList();
        }

        private void AddGameDir(object s, EventArgs e)
        {
            if (scanning) { ShowTip("正在扫描上一个目录，稍等一下"); return; }
            using (FolderBrowserDialog f = new FolderBrowserDialog())
            {
                f.Description = "选择程序（游戏）的安装目录，程序会扫描其中的 exe 并自动识别中文名";
                f.ShowNewFolderButton = false;
                if (f.ShowDialog(this) != DialogResult.OK) return;

                string path = f.SelectedPath.TrimEnd('\\');
                foreach (string d in gameDirs)
                {
                    if (string.Equals(d, path, StringComparison.OrdinalIgnoreCase))
                    {
                        ShowTip("这个目录已经添加过了");
                        return;
                    }
                }

                saveFailed = false;
                gameDirs.Add(path);
                SaveGameDirs();

                // 扫描丢到后台，网络目录/大目录也不会把界面卡死
                RescanGamesAsync(delegate(double sec)
                {
                    if (saveFailed)
                        ShowTip("识别到 " + gameEntries.Count + " 个 exe（用时 "
                            + sec.ToString("0.0") + " 秒），但配置写入失败，重启后会丢失");
                    else
                        ShowTip("已添加 " + path + "，识别到 " + gameEntries.Count
                            + " 个 exe，合成 1 个程序，用时 " + sec.ToString("0.0") + " 秒");
                });
            }
        }

        private void AddGameDirMenu(object s, MouseEventArgs e)
        {
            if (e.Button != MouseButtons.Right) return;

            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Font = new Font("Microsoft YaHei UI", 9F);

            if (gameDirs.Count == 0)
            {
                ToolStripMenuItem none = new ToolStripMenuItem("还没有登记目录");
                none.Enabled = false;
                menu.Items.Add(none);
            }
            else
            {
                ToolStripMenuItem head = new ToolStripMenuItem("已登记 " + gameDirs.Count + " 个目录（点一项即删除）");
                head.Enabled = false;
                menu.Items.Add(head);

                foreach (string d in gameDirs.ToArray())
                {
                    string dir = d;
                    int cnt = 0;
                    foreach (GameEntry en in gameEntries)
                        if (en.Path.StartsWith(dir, StringComparison.OrdinalIgnoreCase)) cnt++;
                    ToolStripMenuItem it = new ToolStripMenuItem(
                        "删除　" + dir + "　（" + cnt + " 个程序）");
                    it.Click += delegate { RemoveGameDir(dir); };
                    menu.Items.Add(it);
                }

                menu.Items.Add(new ToolStripSeparator());
                ToolStripMenuItem all = new ToolStripMenuItem("清空全部登记");
                all.Click += delegate { ClearGameDirs(); };
                menu.Items.Add(all);
            }

            menu.Show(btnAddGame, new Point(0, btnAddGame.Height));
        }

        private void RemoveGameDir(string dir)
        {
            if (scanning) { ShowTip("正在扫描目录，稍等一下"); return; }
            for (int i = gameDirs.Count - 1; i >= 0; i--)
                if (string.Equals(gameDirs[i], dir, StringComparison.OrdinalIgnoreCase))
                    gameDirs.RemoveAt(i);

            gameEntries.RemoveAll(delegate(GameEntry en)
            {
                return en.Path.StartsWith(dir, StringComparison.OrdinalIgnoreCase);
            });

            gameNameByExe.Clear();
            foreach (GameEntry en in gameEntries)
                if (!gameNameByExe.ContainsKey(en.Exe))
                    gameNameByExe[en.Exe] = en.CnName;

            SaveGameDirs();
            SaveGameList();
            FillList();
            ShowTip("已删除目录登记：" + dir);
        }

        private void ClearGameDirs()
        {
            if (scanning) { ShowTip("正在扫描目录，稍等一下"); return; }
            gameDirs.Clear();
            gameEntries.Clear();
            gameNameByExe.Clear();
            ignoredPaths.Clear();
            SaveGameDirs();
            SaveGameList();
            FillList();
            ShowTip("已清空全部目录登记与程序清单");
        }

        private void ShowOptionMenu()
        {
            GameOption o = cmbGame.SelectedItem as GameOption;
            if (o == null) { ShowTip("先在下拉框里选中一个程序"); return; }

            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Font = new Font("Microsoft YaHei UI", 9F);
            ToolStripMenuItem del = new ToolStripMenuItem("从清单移除：" + o.Label);
            del.Click += delegate { RemoveGameOption(o); };
            menu.Items.Add(del);
            menu.Show(cmbGame, new Point(0, cmbGame.Height));
        }

        private void RemoveGameOption(GameOption opt)
        {
            if (scanning) { ShowTip("正在扫描目录，稍等一下"); return; }
            foreach (GameEntry entry in opt.Entries)
            {
                GameEntry ent = entry;
                gameEntries.RemoveAll(delegate(GameEntry en)
                {
                    return string.Equals(en.Path, ent.Path, StringComparison.OrdinalIgnoreCase);
                });
                ignoredPaths.Add(entry.Path);
                if (gameNameByExe.ContainsKey(entry.Exe)) gameNameByExe.Remove(entry.Exe);
            }
            SaveGameList();
            FillList();
            ShowTip("已从清单移除：" + opt.Label);
        }

        private void RescanGames()
        {
            // 全程在局部变量里攒结果，扫完一次性换引用：
            // UI 线程要么看到旧列表、要么看到完整的新列表，不会读到半成品
            List<GameEntry> found = new List<GameEntry>();
            foreach (string d in gameDirs)
                ScanDir(d, 0, d, found);

            List<GameEntry> keep = new List<GameEntry>();
            foreach (GameEntry e in found)
                if (!ignoredPaths.Contains(e.Path)) keep.Add(e);

            Dictionary<string, string> names =
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (GameEntry e in keep)
                if (!names.ContainsKey(e.Exe)) names[e.Exe] = e.CnName;

            gameEntries = keep;
            gameNameByExe = names;
            SaveGameList();
        }

        // 扫描放到后台线程，避免选到网络共享/大目录时界面假死
        private bool scanning;

        private int scanCount;
        private DateTime scanStart;
        private Timer tScan;

        // 扫描放后台；同时给实时进度和最终耗时，代替凭空的"预计几秒"
        private void RescanGamesAsync(Action<double> done)
        {
            if (scanning) return;
            scanning = true;
            scanCount = 0;
            scanStart = DateTime.Now;
            Cursor = Cursors.WaitCursor;
            Update();

            if (tScan == null)
            {
                tScan = new Timer();
                tScan.Interval = 400;
                tScan.Tick += delegate
                {
                    if (!scanning) return;
                    ShowTip("正在扫描… 已处理 " + scanCount + " 个 exe，用时 "
                        + ((int)(DateTime.Now - scanStart).TotalSeconds) + " 秒");
                };
            }
            tScan.Start();
            ShowTip("正在扫描该目录，文件多时要等一会儿");

            System.Threading.Thread t = new System.Threading.Thread(delegate()
            {
                Exception ex = null;
                try { RescanGames(); }
                catch (Exception e2) { ex = e2; LogLine("扫描出错：" + e2.Message); }

                try
                {
                    BeginInvoke((MethodInvoker)delegate
                    {
                        scanning = false;
                        if (tScan != null) tScan.Stop();
                        Cursor = Cursors.Default;
                        if (ex != null) ShowTip("扫描出错：" + ex.Message);
                        FillList();
                        double sec = (DateTime.Now - scanStart).TotalSeconds;
                        LogLine("扫描用时 " + sec.ToString("0.0") + " 秒，处理 " + scanCount + " 个 exe");
                        if (done != null) done(sec);
                        else ShowTip("已识别 " + gameEntries.Count + " 个 exe，用时 "
                            + sec.ToString("0.0") + " 秒");
                    });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Start();
        }

        private void ScanDir(string dir, int depth, string root, List<GameEntry> into)
        {
            if (depth > 4 || into.Count >= 600) return;
            try
            {
                foreach (string f in Directory.GetFiles(dir, "*.exe"))
                {
                    if (SkipExe(f)) continue;
                    into.Add(new GameEntry
                    {
                        Exe = System.IO.Path.GetFileName(f),
                        Path = f,
                        CnName = DescribeExe(f),
                        Root = root
                    });
                    scanCount++;
                    if (into.Count >= 600) return;
                }
            }
            catch { }
            try
            {
                foreach (string sub in Directory.GetDirectories(dir))
                {
                    string sn = System.IO.Path.GetFileName(sub).ToLower();
                    if (sn.StartsWith("_")) continue;
                    if (sn.Contains("redist") || sn.Contains("vcredist") || sn.Contains("directx")
                        || sn.Contains("docs") || sn.Contains("dotnet") || sn.Contains("crashreport")
                        || sn.Contains("thirdparty") || sn.Contains("tools"))
                        continue;
                    ScanDir(sub, depth + 1, root, into);
                }
            }
            catch { }
        }

        // 组件/工具/卸载器所在路径，一律不算游戏
        private static readonly string[] SkipPathParts = {
            "\\launcher\\", "\\weblogin\\", "\\tenprotect\\", "\\qbblink", "\\livebox\\",
            "\\icreate\\", "\\tinydl\\", "\\teniodl\\", "\\wegame", "\\redist",
            "\\_commonredist", "\\uninstall", "\\support\\", "\\docs\\"
        };

        private static bool SkipExe(string fullPath)
        {
            string p = fullPath.ToLower().Replace('/', '\\');
            foreach (string s in SkipPathParts)
                if (p.IndexOf(s, StringComparison.Ordinal) >= 0) return true;

            string n = System.IO.Path.GetFileName(fullPath).ToLower();
            string[] bad = { "unins", "setup", "install", "vcredist", "dxsetup", "dxwebsetup",
                "crashpad", "crashreport", "cleanup", "helper", "crash", "bugreport", "gpu_",
                "ffmpeg", "ffprobe", "obs-", "cut-", "recorder", "updater", "download",
                "browser", "webview", "diagnos", "repair", "tenio", "卸载",
                "msdkweb", "cefsub", "unrealcef", "webhelper", "launcher" };
            foreach (string b in bad)
                if (n.IndexOf(b, StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        private static string DescribeExe(string path)
        {
            string desc = "";
            try
            {
                FileVersionInfo vi = FileVersionInfo.GetVersionInfo(path);
                desc = vi.FileDescription == null ? "" : vi.FileDescription.Trim();
            }
            catch { }

            if (desc.Length > 0 && HasCjk(desc)) return desc;

            string dirPath = System.IO.Path.GetDirectoryName(path);
            for (int i = 0; i < 3 && !string.IsNullOrEmpty(dirPath); i++)
            {
                string name = System.IO.Path.GetFileName(dirPath);
                if (!string.IsNullOrEmpty(name) && HasCjk(name)) return name;
                dirPath = System.IO.Path.GetDirectoryName(dirPath);
            }

            // 安装信息里登记的中文名（如“三角洲行动”），按安装目录往上匹配
            LoadCnNames();
            string probe = System.IO.Path.GetDirectoryName(path);
            for (int i = 0; i < 6 && !string.IsNullOrEmpty(probe); i++)
            {
                string cn;
                if (cnNameByDir.TryGetValue(probe.TrimEnd('\\').ToLower(), out cn)) return cn;
                probe = System.IO.Path.GetDirectoryName(probe);
            }

            if (desc.Length > 0) return desc;
            return System.IO.Path.GetFileNameWithoutExtension(path);
        }

        private static Dictionary<string, string> cnNameByDir;

        private static void LoadCnNames()
        {
            if (cnNameByDir != null) return;
            cnNameByDir = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string[] roots = {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            };
            RegistryKey[] hives = { Registry.LocalMachine, Registry.CurrentUser };
            foreach (RegistryKey hive in hives)
            foreach (string root in roots)
            {
                try
                {
                    using (RegistryKey k = hive.OpenSubKey(root))
                    {
                        if (k == null) continue;
                        foreach (string sub in k.GetSubKeyNames())
                        {
                            try
                            {
                                using (RegistryKey sk = k.OpenSubKey(sub))
                                {
                                    if (sk == null) continue;
                                    string dn = sk.GetValue("DisplayName") as string;
                                    if (dn == null || !HasCjk(dn)) continue;
                                    dn = dn.Trim();
                                    AddDirKey(sk.GetValue("InstallLocation") as string, dn);

                                    string icon = sk.GetValue("DisplayIcon") as string;
                                    if (icon != null)
                                    {
                                        string ip = icon.Trim().Trim('"');
                                        int comma = ip.LastIndexOf(',');
                                        if (comma > 2) ip = ip.Substring(0, comma);
                                        ip = ip.Trim('"').Trim();
                                        try { ip = System.IO.Path.GetDirectoryName(ip); }
                                        catch { ip = null; }
                                        AddDirKey(ip, dn);
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                }
                catch { }
            }
        }

        private static void AddDirKey(string dir, string cn)
        {
            if (string.IsNullOrEmpty(dir)) return;
            string d = dir.Trim().TrimEnd('\\');
            if (d.Length < 4) return;
            string k1 = d.ToLower();
            if (!cnNameByDir.ContainsKey(k1)) cnNameByDir[k1] = cn;

            // 再上溯一层，兼容“安装目录\launcher”这种登记方式
            try
            {
                string up = System.IO.Path.GetDirectoryName(d);
                if (!string.IsNullOrEmpty(up))
                {
                    string u = up.TrimEnd('\\');
                    if (u.Length >= 4)
                    {
                        string k2 = u.ToLower();
                        if (!cnNameByDir.ContainsKey(k2)) cnNameByDir[k2] = cn;
                    }
                }
            }
            catch { }
        }

        private static bool HasCjk(string s)
        {
            foreach (char c in s)
                if (c >= '\u4e00' && c <= '\u9fff') return true;
            return false;
        }

        private void LoadGameConfig()
        {
            try
            {
                if (File.Exists(CfgDirsPath()))
                {
                    foreach (string line in File.ReadAllLines(CfgDirsPath(), Encoding.UTF8))
                    {
                        string t = line.Trim();
                        if (t.Length == 0 || !Directory.Exists(t)) continue;
                        bool dup = false;
                        foreach (string d in gameDirs)
                            if (string.Equals(d, t, StringComparison.OrdinalIgnoreCase)) dup = true;
                        if (!dup) gameDirs.Add(t);
                    }
                }
                if (File.Exists(CfgListPath()))
                {
                    foreach (string line in File.ReadAllLines(CfgListPath(), Encoding.UTF8))
                    {
                        if (line.StartsWith("!", StringComparison.Ordinal))
                        {
                            string ip = line.Substring(1).Trim();
                            if (ip.Length > 0) ignoredPaths.Add(ip);
                            continue;
                        }
                        string[] parts = line.Split('\t');
                        if (parts.Length < 2) continue;
                        if (!File.Exists(parts[1])) continue;
                        if (ignoredPaths.Contains(parts[1])) continue;
                        gameEntries.Add(new GameEntry
                        {
                            CnName = parts[0],
                            Path = parts[1],
                            Exe = System.IO.Path.GetFileName(parts[1]),
                            Root = parts.Length >= 3 ? parts[2] : InferRoot(parts[1])
                        });
                    }
                }
                if (gameEntries.Count == 0 && gameDirs.Count > 0)
                {
                    // 构造期只登记"待重扫"，真正扫描等窗口出来后在后台做，别拖慢启动
                    needRescan = true;
                }
                else
                {
                    gameNameByExe.Clear();
                    foreach (GameEntry e in gameEntries)
                        if (!gameNameByExe.ContainsKey(e.Exe))
                            gameNameByExe[e.Exe] = e.CnName;
                }
            }
            catch { }
        }

        private static string CfgDirsPath()
        {
            return System.IO.Path.Combine(DataDir(), "游戏目录.txt");
        }

        private static string CfgListPath()
        {
            return System.IO.Path.Combine(DataDir(), "游戏清单.txt");
        }

        private bool saveFailed;

        // 先写临时文件再原子替换，避免断电/被强杀时留下半截配置
        private static void WriteTextAtomic(string path, string content)
        {
            string tmp = path + ".new";
            File.WriteAllText(tmp, content, new UTF8Encoding(false));
            if (!File.Exists(path)) { File.Move(tmp, path); return; }
            try
            {
                File.Replace(tmp, path, null);      // NTFS：原子替换
            }
            catch
            {
                // exFAT / FAT32 / 网络共享不支持 Replace 语义，退化成"删掉再改名"，否则配置永远存不下来
                File.Delete(path);
                File.Move(tmp, path);
            }
            finally
            {
                if (File.Exists(tmp)) { try { File.Delete(tmp); } catch { } }
            }
        }

        private void SaveGameDirs()
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                foreach (string d in gameDirs) sb.AppendLine(d);
                WriteTextAtomic(CfgDirsPath(), sb.ToString());
            }
            catch (Exception ex)
            {
                saveFailed = true;
                LogLine("保存目录失败：" + ex.Message);
            }
        }

        private string InferRoot(string path)
        {
            string best = "";
            foreach (string d in gameDirs)
            {
                if (path.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(path, d, StringComparison.OrdinalIgnoreCase))
                {
                    if (d.Length > best.Length) best = d;
                }
            }
            if (best.Length > 0) return best;
            try { return System.IO.Path.GetDirectoryName(path); }
            catch { return ""; }
        }

        private void SaveGameList()
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                foreach (GameEntry e in gameEntries)
                    sb.AppendLine(e.CnName + "\t" + e.Path + "\t" + (e.Root == null ? "" : e.Root));
                foreach (string ip in ignoredPaths)
                    sb.AppendLine("!" + ip);
                WriteTextAtomic(CfgListPath(), sb.ToString());
            }
            catch (Exception ex)
            {
                saveFailed = true;
                LogLine("保存清单失败：" + ex.Message);
            }
        }

        // ============ 数据目录：跟着主目录走，一个文件夹就是完整的一份 ============
        // exe 本体放在 bin\ 里，主目录只放一个快捷方式；data\ 和 logs\ 仍然挂在主目录下，
        // 这样不管从快捷方式还是从 bin\ 里直接双击启动，读写的是同一份数据。
        // 登记的游戏目录 / 清单 / 说明 / 日志全在这一个文件夹里，拷走就是完整状态。
        // 主目录不可写（比如放进 Program Files）时才退回 %LOCALAPPDATA%\Xtools。
        private static string dataDir;

        // exe 在 bin\ 子目录里时，主目录 = 父目录；exe 直接放根上时主目录 = exe 所在目录
        internal static string RootDir()
        {
            string exeDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
            try
            {
                DirectoryInfo me = new DirectoryInfo(exeDir);
                if (me.Parent != null
                    && string.Equals(me.Name, "bin", StringComparison.OrdinalIgnoreCase))
                    return me.Parent.FullName.TrimEnd('\\');
            }
            catch { }
            return exeDir;
        }

        internal static string DataDir()
        {
            if (dataDir != null) return dataDir;
            string exeDir = RootDir();
            if (CanWrite(exeDir))
            {
                // 数据单独放 data 子文件夹，程序目录根上只留 exe
                string sub = System.IO.Path.Combine(exeDir, "data");
                try { System.IO.Directory.CreateDirectory(sub); } catch { }
                if (CanWrite(sub))
                {
                    dataDir = sub;
                    MigrateLegacyData(sub, exeDir);
                    return dataDir;
                }
                dataDir = exeDir;       // 子文件夹建不了就退回根目录，功能不受影响
                return dataDir;
            }
            string root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (root != null && root.Length > 0)
            {
                string local = System.IO.Path.Combine(root, "Xtools");
                try { System.IO.Directory.CreateDirectory(local); } catch { }
                if (CanWrite(local)) { dataDir = local; return dataDir; }
            }
            dataDir = exeDir;
            return dataDir;
        }

        private static bool dataMigrated;

        // 老数据可能在 exe 旁边、%LOCALAPPDATA%\Xtools，或上一版用的中文目录名 数据\、说明\ 里：
        // 缺什么补什么，已有的不覆盖
        private static void MigrateLegacyData(string target, string exeDir)
        {
            if (dataMigrated) return;
            dataMigrated = true;
            try
            {
                string[] names = new string[] { "程序说明.txt", "游戏目录.txt", "游戏清单.txt" };
                string appData = System.IO.Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Xtools");
                string[] sources = new string[]
                {
                    System.IO.Path.Combine(exeDir, "数据"),     // 上一版的中文数据目录
                    System.IO.Path.Combine(exeDir, "说明"),
                    exeDir,                                     // 更早版本直接放在根上
                    appData
                };
                foreach (string from in sources)
                {
                    if (!Directory.Exists(from)) continue;
                    if (string.Equals(
                        System.IO.Path.GetFullPath(from).TrimEnd('\\'),
                        System.IO.Path.GetFullPath(target).TrimEnd('\\'),
                        StringComparison.OrdinalIgnoreCase)) continue;
                    bool moved = false;
                    foreach (string n in names)
                    {
                        string o = System.IO.Path.Combine(from, n);
                        string w = System.IO.Path.Combine(target, n);
                        if (File.Exists(o) && !File.Exists(w))
                        {
                            try { File.Copy(o, w); moved = true; } catch { }
                        }
                    }
                    if (moved) LogLine("已把 " + from + " 里的旧数据搬进 data");
                }
            }
            catch { }
        }

        private static bool CanWrite(string dir)
        {
            string probe = System.IO.Path.Combine(dir, ".xtools-wtest");
            try
            {
                using (FileStream fs = new FileStream(probe, FileMode.Create, FileAccess.Write, FileShare.None)) { }
                File.Delete(probe);
                return true;
            }
            catch { return false; }
        }

        // 日志单独放 logs：一个文件夹拷走，日志跟着走，桌面和 AppData 不留文件
        private static string logDir;

        private static string LogDir()
        {
            if (logDir != null) return logDir;
            string root = RootDir();
            string sub = System.IO.Path.Combine(root, "logs");
            try { Directory.CreateDirectory(sub); } catch { }
            logDir = CanWrite(sub) ? sub : DataDir();   // 建不了就退回数据目录，日志照样能写
            return logDir;
        }

        private static string LogPath()
        {
            return System.IO.Path.Combine(LogDir(), "Xtools.log");
        }

        // 轻量日志：只记会改变系统状态的动作，出问题能回查；超 256KB 自动重建
        internal static void LogLine(string s)
        {
            try
            {
                string p = LogPath();
                if (File.Exists(p) && new FileInfo(p).Length > 256 * 1024) File.Delete(p);
                File.AppendAllText(p,
                    DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + s + "\r\n",
                    new UTF8Encoding(false));
            }
            catch { }
        }

        private void ShowTip(string text)
        {
            lbInfo.Text = text;
            lbInfo.ForeColor = Ui.Muted;
            tMsg.Stop();
            tMsg.Start();
        }

        // ---------- Game DVR / 全屏优化 ----------
        private const string DvrKey = "System\\GameConfigStore";
        private bool dvrLoading;

        private void LoadDvrState()
        {
            dvrLoading = true;
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(DvrKey, false))
                {
                    int enabled = 1, fse = 0;
                    if (k != null)
                    {
                        object v = k.GetValue("GameDVR_Enabled");
                        if (v != null) enabled = Convert.ToInt32(v);
                        object f = k.GetValue("GameDVR_FSEBehaviorMode");
                        if (f != null) fse = Convert.ToInt32(f);
                    }
                    chkDvr.Checked = (enabled == 0 && fse == 2);
                }
            }
            catch (Exception ex)
            {
                LogLine("读取 DVR 状态失败：" + ex.Message);
            }
            dvrLoading = false;
        }

        private void ApplyDvr()
        {
            if (dvrLoading) return;
            if (Session.DifferentAccount())
            {
                // 把开关拨回去，界面不能显示"已关闭"但实际改的是别人账户
                dvrLoading = true;
                chkDvr.Checked = !chkDvr.Checked;
                dvrLoading = false;
                ShowTip("当前是以另一个账户运行的，这个开关只会改到那个账户的全屏优化设置，已忽略");
                return;
            }
            bool off = chkDvr.Checked;
            try
            {
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(DvrKey))
                {
                    if (k == null) { ShowTip("无法写入注册表项"); return; }
                    if (off) SaveDvrBackupOnce(k);

                    int e2, f2, h2;
                    if (off)
                    {
                        e2 = 0; f2 = 2; h2 = 1;
                    }
                    else if (!TryReadDvrBackup(out e2, out f2, out h2))
                    {
                        // 没有备份才退回出厂值
                        e2 = 1; f2 = 0; h2 = 0;
                    }

                    k.SetValue("GameDVR_Enabled", e2, RegistryValueKind.DWord);
                    k.SetValue("GameDVR_FSEBehaviorMode", f2, RegistryValueKind.DWord);
                    k.SetValue("GameDVR_HonorUserFSEBehaviorMode", h2, RegistryValueKind.DWord);
                }
                ShowTip(off
                    ? "已关闭全屏优化与 Game DVR，重新启动游戏生效"
                    : "已恢复打开这个开关之前的原始设置");
                LogLine("dvr -> " + (off ? "off" : "restore"));
            }
            catch (Exception ex)
            {
                ShowTip("写入失败：" + ex.Message);
                LogLine("dvr 写入失败：" + ex.Message);
            }
        }

        // 第一次关之前，把本机原来的三个值存下来，恢复时写回原值而不是写死 1/0/0
        // 键名跟着程序自己走，不再沿用旧项目名，避免和别的工具共用一份备份
        private const string DvrBackupKey = "Software\\Xtools\\DvrBackup";
        private const string DvrBackupKeyOld = "Software\\ProcessManager\\DvrBackup";

        private static void SaveDvrBackupOnce(RegistryKey live)
        {
            try
            {
                using (RegistryKey b = Registry.CurrentUser.CreateSubKey(DvrBackupKey))
                {
                    if (b == null || b.GetValue("Saved") != null) return;
                    b.SetValue("Enabled", Convert.ToInt32(live.GetValue("GameDVR_Enabled", 1)),
                        RegistryValueKind.DWord);
                    b.SetValue("Fse", Convert.ToInt32(live.GetValue("GameDVR_FSEBehaviorMode", 0)),
                        RegistryValueKind.DWord);
                    b.SetValue("Honor", Convert.ToInt32(live.GetValue("GameDVR_HonorUserFSEBehaviorMode", 0)),
                        RegistryValueKind.DWord);
                    b.SetValue("Saved", 1, RegistryValueKind.DWord);
                }
            }
            catch { }
        }

        private static bool TryReadDvrBackup(out int e, out int f, out int h)
        {
            // 先读新键，读不到再兼容旧版本留下的备份，避免恢复时误退回出厂值
            if (TryReadDvrBackupKey(DvrBackupKey, out e, out f, out h)) return true;
            return TryReadDvrBackupKey(DvrBackupKeyOld, out e, out f, out h);
        }

        private static bool TryReadDvrBackupKey(string key, out int e, out int f, out int h)
        {
            e = 1; f = 0; h = 0;
            try
            {
                using (RegistryKey b = Registry.CurrentUser.OpenSubKey(key, false))
                {
                    if (b == null || b.GetValue("Saved") == null) return false;
                    object v;
                    v = b.GetValue("Enabled"); if (v != null) e = Convert.ToInt32(v);
                    v = b.GetValue("Fse"); if (v != null) f = Convert.ToInt32(v);
                    v = b.GetValue("Honor"); if (v != null) h = Convert.ToInt32(v);
                    return true;
                }
            }
            catch { return false; }
        }

        private static string PidText(PGroup g)
        {
            StringBuilder sb = new StringBuilder();
            int n = g.Items.Count;
            for (int i = 0; i < n && i < 8; i++)
            {
                if (i > 0) sb.Append(", ");
                sb.Append(g.Items[i].Pid);
            }
            if (n > 8) sb.Append(" …共 " + n + " 个");
            return sb.ToString();
        }

        // 只保留"仍然存在、且没被整组勾选"的单进程目标，顺带去重
        private List<PidRef> EffectivePidRefs()
        {
            List<PidRef> res = new List<PidRef>();
            if (checkedPids.Count == 0) return res;

            foreach (PGroup g in groups)
            {
                if (checkedNames.Contains(g.Name)) continue;    // 整个程序都杀，不必再列
                foreach (PInfo p in g.Items)
                {
                    string owner;
                    if (checkedPids.TryGetValue(p.Pid, out owner)
                        && string.Equals(owner, g.Name, StringComparison.OrdinalIgnoreCase))
                    {
                        res.Add(new PidRef { Group = g.Name, Pid = p.Pid });
                    }
                }
            }
            return res;
        }

        private void UpdateCount()
        {
            if (tMsg != null) tMsg.Stop();
            lbInfo.ForeColor = Color.Black;

            int totalProcs = 0;
            long totalMem = 0;
            foreach (PGroup g in groups)
            {
                totalProcs += g.Items.Count;
                totalMem += g.Mem;
            }

            int checkedProgs = 0;
            foreach (PGroup g in groups)
                if (checkedNames.Contains(g.Name)) checkedProgs++;

            int checkedProcs = EffectivePidRefs().Count;
            int checkedTotal = checkedProgs + checkedProcs;

            // 勾选数量已经显示在结束按钮上，这里只报总量，避免一行字被裁掉
            lbInfo.Text = groups.Count + " 个程序 / " + totalProcs + " 个进程 · "
                + (totalMem / 1073741824.0).ToString("0.0") + " GB";
            btnKill.Text = checkedTotal > 0
                ? "结束所选（" + checkedTotal + "）"
                : "结束所选程序的所有进程";
        }

        private void KillSelected(object s, EventArgs e)
        {
            List<PGroup> targets = new List<PGroup>();
            foreach (PGroup g in groups)
                if (checkedNames.Contains(g.Name)) targets.Add(g);

            List<PidRef> pidTargets = EffectivePidRefs();

            if (targets.Count == 0 && pidTargets.Count == 0)
            {
                ShowTip("先在左侧方框里勾选要结束的程序或进程");
                return;
            }

            int ok = 0, fail = 0, skip = 0;
            List<string> survivors = new List<string>();
            // 结束 + 复查要占住一两秒，期间锁住按钮，免得连点造成重复操作
            btnKill.Enabled = false;
            Cursor = Cursors.WaitCursor;
            try { KillGroups(targets, pidTargets, ref ok, ref fail, ref skip, survivors); }
            finally { btnKill.Enabled = true; Cursor = Cursors.Default; }

            checkedNames.Clear();
            checkedPids.Clear();
            tbSearch.Clear();
            RefreshList(false);

            // 刷新后同名的程序还在，说明它有守护进程（服务、驱动、宿主进程）又被拉起来了。
            // 这不是「没杀掉」，但用户看到的是一样的：列表里它还在，所以必须分开来讲。
            HashSet<string> asked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (PGroup g in targets) asked.Add(g.Name);
            List<string> reloaded = new List<string>();
            foreach (PGroup g in groups)
                if (asked.Contains(g.Name))
                {
                    string nm = CleanName(g.Name);
                    if (!reloaded.Contains(nm)) reloaded.Add(nm);
                }

            string res = "已结束 " + ok + " 个进程";
            if (fail > 0) res += "，" + fail + " 个没结束";
            if (reloaded.Count > 0) res += "，" + reloaded.Count + " 个又被拉起";
            if (skip > 0) res += "，跳过 " + skip + " 个";
            lbInfo.Text = res;
            lbInfo.ForeColor = (fail > 0 || reloaded.Count > 0)
                ? Color.FromArgb(178, 34, 34) : Color.FromArgb(0, 110, 60);
            tMsg.Stop();
            tMsg.Start();
            LogLine("kill ok=" + ok + " fail=" + fail + " skip=" + skip
                + " 程序=" + targets.Count + " 单进程=" + pidTargets.Count
                + (survivors.Count > 0 ? " 未结束=" + string.Join(",", survivors.ToArray()) : "")
                + (reloaded.Count > 0 ? " 被拉起=" + string.Join(",", reloaded.ToArray()) : ""));
        }

        // 结果栏只放得下几个名字，多的用「等 N 个」带过，完整名单在日志里
        private static string NameList(List<string> list, int max)
        {
            if (list == null || list.Count == 0) return "";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < list.Count && i < max; i++)
            {
                if (i > 0) sb.Append("、");
                sb.Append(list[i]);
            }
            if (list.Count > max) sb.Append(" 等 " + list.Count + " 个");
            return sb.ToString();
        }

        public static void KillGroups(List<PGroup> targets, List<PidRef> pidTargets,
            ref int ok, ref int fail, ref int skip, List<string> survivors)
        {
            int selfPid = Process.GetCurrentProcess().Id;
            List<int> issuedPid = new List<int>();
            List<string> issuedName = new List<string>();

            foreach (PGroup g in targets)
            {
                // 双重拦截：状态位 + 名单实时复核，任一处改名/漏同步都不会真的动手
                if (g.Critical || g.Self || Notes.IsMust(g.Name))
                {
                    skip += g.Items.Count;
                    continue;
                }

                foreach (PInfo p in g.Items)
                    if (KillOne(g.Name, p.Pid, selfPid, ref skip, ref fail))
                    {
                        issuedPid.Add(p.Pid);
                        issuedName.Add(CleanName(g.Name));
                    }
            }

            // 单进程：同样走组级复核，系统关键程序里的单个进程也不许动
            if (pidTargets != null)
            {
                foreach (PidRef t in pidTargets)
                {
                    if (Notes.IsMust(t.Group)
                        || Sys.CriticalNames.Contains(t.Group))
                    {
                        skip++;
                        continue;
                    }
                    if (KillOne(t.Group, t.Pid, selfPid, ref skip, ref fail))
                    {
                        issuedPid.Add(t.Pid);
                        issuedName.Add(CleanName(t.Group));
                    }
                }
            }

            // 终止是异步的：Kill() 只发出请求，系统回收要几十到几百毫秒；
            // 还有一类程序有守护（服务、驱动、宿主进程），被杀会立刻重新拉起。
            // 所以发出请求后等一下复查，还活着的补一刀，最后把确实没死的挑出来如实报给用户，
            // 而不是把「请求已发出」当成「已经结束」直接算成功。
            if (issuedPid.Count == 0) return;

            System.Threading.Thread.Sleep(600);
            for (int i = 0; i < issuedPid.Count; i++)
                if (IsAlive(issuedPid[i])) KillQuiet(issuedPid[i]);
            System.Threading.Thread.Sleep(600);

            for (int i = 0; i < issuedPid.Count; i++)
            {
                if (!IsAlive(issuedPid[i])) { ok++; continue; }
                fail++;
                string nm = issuedName[i];
                if (!survivors.Contains(nm)) survivors.Add(nm);
            }
        }

        // 按 PID 判断进程是否还活着：读不到状态时按「还活着」算，宁可多报一次失败也不谎报成功
        private static bool IsAlive(int pid)
        {
            try
            {
                using (Process p = Process.GetProcessById(pid))
                    return !p.HasExited;
            }
            catch (ArgumentException) { return false; }     // 查不到 = 已经没了
            catch { return true; }
        }

        private static void KillQuiet(int pid)
        {
            try
            {
                using (Process p = Process.GetProcessById(pid)) p.Kill();
            }
            catch { }   // 补刀失败没有第二次机会了，留到后面的复查里去统计
        }

        private static string CleanName(string n)
        {
            return (n.Length > 4 && n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                ? n.Substring(0, n.Length - 4) : n;
        }

        // 结束一个进程：先按 PID 取，再用进程名复核，名字对不上就跳过（防 PID 复用）
        // 返回 true 只代表「终止请求已经发出」，是否真的退出由调用方复查后统计
        private static bool KillOne(string groupName, int pid, int selfPid,
            ref int skip, ref int fail)
        {
            if (pid == selfPid) { skip++; return false; }

            string want = CleanName(groupName);

            Process pr = null;
            try
            {
                pr = Process.GetProcessById(pid);
                if (!string.Equals(pr.ProcessName, want, StringComparison.OrdinalIgnoreCase))
                {
                    skip++;
                    return false;
                }
                pr.Kill();
                return true;
            }
            catch (ArgumentException) { skip++; return false; }   // 进程在快照之后自己退出了
            catch (Exception ex)
            {
                fail++;
                LogLine("kill fail pid=" + pid + " " + groupName + " -> "
                    + ex.GetType().Name + ": " + ex.Message);
                return false;
            }
            finally { if (pr != null) pr.Dispose(); }
        }
    }
}
