import Cocoa
import ServiceManagement
import CryptoKit
import Darwin

struct Config: Codable {
    let hook:String
    let secret:String
    var valid:Bool {
        hook.range(of:"^https://open[.]feishu[.]cn/open-apis/bot/v2/hook/[a-zA-Z0-9_-]+$",options:.regularExpression) != nil
    }
    func body(_ text:String, _ ts:String) -> Data {
        var obj:[String:Any] = ["msg_type":"text","content":["text":text]]
        if !secret.isEmpty {
            let key = SymmetricKey(data:Data((ts+"\n"+secret).utf8))
            obj["timestamp"] = ts
            obj["sign"] = Data(HMAC<SHA256>.authenticationCode(for:Data(),using:key)).base64EncodedString()
        }
        return try! JSONSerialization.data(withJSONObject:obj)
    }
}
struct LocalStore {
    let folder:URL
    var file:URL {folder.appendingPathComponent("config.json")}
    func prepare() throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath:folder.path) {
            try fm.createDirectory(at:folder,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        }
        let meta = try fm.attributesOfItem(atPath:folder.path)
        guard meta[.type] as? FileAttributeType == .typeDirectory,
              (meta[.ownerAccountID] as? NSNumber)?.uint32Value == getuid() else {throw CocoaError(.fileWriteNoPermission)}
        try fm.setAttributes([.posixPermissions:0o700],ofItemAtPath:folder.path)
    }
    func save(_ config:Config) throws {
        try prepare()
        let data = try JSONEncoder().encode(config)
        let temp = folder.appendingPathComponent("."+UUID().uuidString)
        let fd = Darwin.open(temp.path,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0o600)
        guard fd >= 0 else {throw CocoaError(.fileWriteUnknown)}
        defer { Darwin.close(fd); Darwin.unlink(temp.path) }
        let handle = FileHandle(fileDescriptor:fd,closeOnDealloc:false)
        try handle.write(contentsOf:data)
        try handle.synchronize()
        guard Darwin.rename(temp.path,file.path)==0 else {throw CocoaError(.fileWriteUnknown)}
    }
    func load() throws -> Config? {
        guard FileManager.default.fileExists(atPath:folder.path) else {return nil}
        try prepare()
        guard FileManager.default.fileExists(atPath:file.path) else {return nil}
        let meta = try FileManager.default.attributesOfItem(atPath:file.path)
        guard meta[.type] as? FileAttributeType == .typeRegular,
              (meta[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
              (meta[.posixPermissions] as? NSNumber)?.intValue == 0o600 else {throw CocoaError(.fileReadNoPermission)}
        let c = try JSONDecoder().decode(Config.self,from:Data(contentsOf:file))
        guard c.valid else { throw CocoaError(.fileReadCorruptFile) }
        return c
    }
    func clear() throws {
        try prepare()
        if Darwin.unlink(file.path) != 0 && errno != ENOENT {throw CocoaError(.fileWriteUnknown)}
    }
}
let store = LocalStore(folder:FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/SMSAlert",isDirectory:true))
import SQLite3
struct ReadFailure:Error { let code:Int32 }
struct Incoming:Equatable { let sender:String; let body:String? }
final class Inbox {
    var db:OpaquePointer?
    var cursor:Int64 = 0
    init(_ path:String) throws {
        let rc = sqlite3_open_v2(path,&db,SQLITE_OPEN_READONLY,nil)
        guard rc == SQLITE_OK else {throw ReadFailure(code:rc)}
        sqlite3_busy_timeout(db,200)
        try rows("SELECT IFNULL(MAX(ROWID),0) FROM message") { q in
            cursor = sqlite3_column_int64(q,0)
        }
    }
    deinit {sqlite3_close(db)}
    private func rows(_ sql:String,_ visit:(OpaquePointer)->Void)throws {
        var stmt:OpaquePointer?
        let rc = sqlite3_prepare_v2(db,sql,-1,&stmt,nil)
        guard rc == SQLITE_OK,let q=stmt else {throw ReadFailure(code:rc)}
        defer{sqlite3_finalize(q)}
        while true {
            let step=sqlite3_step(q)
            if step == SQLITE_DONE {return}
            guard step == SQLITE_ROW else {throw ReadFailure(code:step)}
            visit(q)
        }
    }
    // Decode only the bounded string in a typedstream, never instantiate archived objects.
    static func richText(_ blob:Data)->String? {
        let bytes = [UInt8](blob)
        guard bytes.starts(with:[4,11]+Array("streamtyped".utf8)),
              let marker=blob.range(of:Data("NSString".utf8)),
              let prefix=blob.range(of:Data([1,43]),in:marker.upperBound..<min(blob.endIndex,marker.upperBound+60))
        else{return nil}
        var i=prefix.upperBound
        guard i<bytes.count else{return nil}
        let type=Int(bytes[i]);i+=1
        var n=type
        if type==129 || type==130 {
            let k=type==129 ? 2 : 4
            guard i+k<=bytes.count else{return nil}
            n=0
            for j in 0..<k {n |= Int(bytes[i+j]) << (8*j)}
            i+=k
        } else if type>127 {return nil}
        guard n>0, n<=bytes.count-i else{return nil}
        return String(bytes:bytes[i..<(i+n)],encoding:.utf8)
    }
    func poll() throws -> (Int,[Incoming]) {
        var next=cursor,total=0,items=[Incoming]()
        try rows("""
        SELECT m.ROWID, upper(trim(m.service)) IN ('SMS','MMS','RCS') AND m.is_from_me=0,
               m.text, m.attributedBody, h.id
        FROM message AS m LEFT JOIN handle AS h ON h.ROWID=m.handle_id
        WHERE m.ROWID > \(cursor) ORDER BY m.ROWID LIMIT 500
        """) { q in
            next=sqlite3_column_int64(q,0)
            total+=1
            guard sqlite3_column_int(q,1)==1 else {return}
            func clean(_ text:String?)->String? {
                guard let t=text?.replacingOccurrences(of:"\u{fffc}",with:""),
                      !t.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty else{return nil}
                return t
            }
            var body=clean(sqlite3_column_text(q,2).map{ String(cString:$0) })
            if body==nil,let ptr=sqlite3_column_blob(q,3) {
                body=clean(Self.richText(Data(bytes:ptr,count:Int(sqlite3_column_bytes(q,3)))))
            }
            let raw=sqlite3_column_text(q,4).map { String(cString:$0) } ?? ""
            let sender=raw.components(separatedBy:.controlCharacters).joined().trimmingCharacters(in:.whitespacesAndNewlines)
            items.append(Incoming(sender:sender.isEmpty ? "未知发件人" : sender,body:body))
        }
        cursor=next
        return (total,items)
    }
}
func notification(_ item:Incoming,time:String)->String {
    "【短信提醒】iPhone · "+time+"\n发件人："+item.sender+"\n"+(item.body ?? "未读取到文字，请在「信息」中查看。")
}
func destinationID(_ c:Config)->String {
    Data(SHA256.hash(data:Data(("sender-v1|"+c.hook).utf8))).base64EncodedString()
}
if CommandLine.arguments.contains("--check") {
    let path = NSTemporaryDirectory()+UUID().uuidString
    var db:OpaquePointer?
    precondition(sqlite3_open(path,&db)==SQLITE_OK)
    func execSQL(_ sql:String) { precondition(sqlite3_exec(db,sql,nil,nil,nil)==SQLITE_OK) }
    execSQL("CREATE TABLE handle(id TEXT); INSERT INTO handle VALUES ('+12025550123'),('106000'),('Demo'),('  '); CREATE TABLE message(service TEXT,is_from_me INTEGER,text TEXT,attributedBody BLOB,handle_id INTEGER); INSERT INTO message VALUES ('SMS',0,'past',NULL,1)")
    let inbox=try! Inbox(path)
    precondition((try! inbox.poll()).0==0)
    let rich=String(repeating:"中文🙂",count:33)
    let n=rich.utf8.count
    let archive=Data([4,11])+Data("streamtyped...NSString".utf8)+Data([1,43,129,UInt8(n%256),UInt8(n/256)])+Data(rich.utf8)+Data([134])
    let hex=archive.map{String(format:"%02x",$0)}.joined()
    execSQL("INSERT INTO message VALUES ('SMS',0,'你好，周末见！',NULL,1),('SMS',1,'out',NULL,2),('iMessage',0,'private',NULL,1),('RCS',0,NULL,X'"+hex+"',2),('MMS',0,NULL,NULL,3),('SMS',0,'missing',NULL,9),('SMS',0,'empty',NULL,4),('SMS',0,'null',NULL,NULL)")
    let result=try! inbox.poll()
    precondition(result.0==8 && result.1.map{$0.body}==["你好，周末见！",rich,nil,"missing","empty","null"])
    precondition(result.1.map{$0.sender}==["+12025550123","106000","Demo","未知发件人","未知发件人","未知发件人"])
    precondition(notification(result.1[0],time:"12:03")=="【短信提醒】iPhone · 12:03\n发件人：+12025550123\n你好，周末见！")
    precondition((try! inbox.poll()).1.isEmpty)
    precondition(Inbox.richText(archive.dropLast(10))==nil)
    let short=Data([4,11])+Data("streamtyped...NSString".utf8)+Data([1,43,3])+Data("abc".utf8)
    precondition(Inbox.richText(short)=="abc")
    let sample=notification(Incoming(sender:"Demo",body:"文字\n换行🙂"),time:"12:03")
    let payload=Config(hook:"",secret:"demo").body(sample,"1234567890")
    let parsed=try! JSONSerialization.jsonObject(with:payload) as! [String:Any]
    precondition((parsed["content"] as! [String:String])["text"]==sample)
    sqlite3_close(db)
    try? FileManager.default.removeItem(atPath:path)
    print("SQLite test passed")
    let c = Config(hook:"https://open.feishu.cn/open-apis/bot/v2/hook/test",secret:"demo")
    precondition(c.valid && !Config(hook:c.hook+"?x",secret:"").valid)
    let test = LocalStore(folder:FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString))
    try! test.save(c)
    let loaded = try! LocalStore(folder:test.folder).load()
    precondition(loaded?.secret == "demo" && loaded?.hook == c.hook)
    let mode = try! FileManager.default.attributesOfItem(atPath:test.folder.path)[.posixPermissions] as! NSNumber
    precondition(mode.intValue == 0o700)
    try! test.save(Config(hook:c.hook,secret:"changed"))
    precondition((try! test.load())?.secret == "changed")
    try! test.clear()
    precondition((try! test.load()) == nil)
    try! FileManager.default.removeItem(at:test.folder)
    print("Local config save, reload, permissions, replace, delete passed")
    print(String(decoding:c.body("test","1234567890"),as:UTF8.self))
    exit(0)
}
final class App:NSObject,NSApplicationDelegate,NSTextFieldDelegate,NSWindowDelegate {
    let win = NSWindow(contentRect:NSRect(x:0,y:0,width:550,height:444),styleMask:[.titled,.closable,.miniaturizable],backing:.buffered,defer:false)
    let hook = NSSecureTextField(), secret = NSSecureTextField()
    let status = NSTextField(wrappingLabelWithString:"")
    let toggle = NSButton()
    var config:Config?
    var inbox:Inbox?
    var timer:Timer?
    let monitorLabel = NSTextField(labelWithString:"监听未启动")
    var count=0
    var skipped=0
    var sessionID = UUID()
    func put(_ v:NSView,_ x:Int,_ y:Int,_ w:Int,_ h:Int) {
        v.frame = NSRect(x:x,y:y,width:w,height:h)
        win.contentView!.addSubview(v)
    }
    func label(_ s:String,_ y:Int,_ size:CGFloat = 13) {
        let t = NSTextField(labelWithString:s)
        t.font = .systemFont(ofSize:size,weight:size > 16 ? .bold : .regular)
        put(t,26,y,500,26)
    }
    private let login = NSButton(checkboxWithTitle:"登录 Mac 时自动启动", target:nil, action:nil)
    private func syncLogin(){
        switch SMAppService.mainApp.status {
        case .enabled:
            login.state = .on
            login.title = "登录 Mac 时自动启动"
        case .requiresApproval:
            login.state = .mixed
            login.title = "登录启动待批准 · 点此打开系统设置"
        default:
            login.state = .off
            login.title = "登录 Mac 时自动启动"
        }
    }
    @objc private func changeLogin(){
        let item = SMAppService.mainApp
        defer {syncLogin()}
        do {
            switch item.status {
            case .requiresApproval:
                SMAppService.openSystemSettingsLoginItems()
                return
            case .enabled:
                try item.unregister()
            default:
                try item.register()
            }
            switch item.status {
            case .enabled: status.stringValue = "已开启登录启动。"
            case .requiresApproval: status.stringValue = "请在系统设置的「登录项」中批准 SMSAlert。"
            default: status.stringValue = "登录启动未开启。"
            }
        } catch {
            status.stringValue = "无法更改登录项，请检查系统设置。"+error.localizedDescription
        }
    }
    func applicationDidBecomeActive(_ notification:Notification){syncLogin()}
    func applicationDidFinishLaunching(_ n:Notification) {
        let menu = NSMenu(), sub = NSMenu()
        let root = menu.addItem(withTitle:"应用",action:nil,keyEquivalent:"")
        root.submenu = sub
        sub.addItem(withTitle:"退出",action:#selector(NSApplication.terminate(_:)),keyEquivalent:"q")
        let edit = menu.addItem(withTitle:"编辑",action:nil,keyEquivalent:"")
        let e = NSMenu(title:"编辑")
        edit.submenu = e
        e.addItem(withTitle:"粘贴",action:Selector(("paste:")),keyEquivalent:"v")
        e.addItem(withTitle:"全选",action:Selector(("selectAll:")),keyEquivalent:"a")
        NSApp.mainMenu = menu
        win.title = "SMSAlert 1.6 · 飞书短信转发"
        win.delegate = self
        win.isReleasedWhenClosed = false
        label("iPhone 短信转发",387,22)
        login.target = self
        login.action = #selector(changeLogin)
        login.allowsMixedState = true
        put(login,26,352,500,25)
        syncLogin()
        label("逐条推送发件号码或原始标识及短信正文，不读取通讯录。",317)
        label("飞书群机器人 Webhook 地址",276)
        hook.placeholderString = "https://open.feishu.cn/open-apis/bot/v2/hook/…"
        put(hook,26,246,498,30)
        label("签名密钥 Secret（机器人未开启签名校验时留空）",206)
        put(secret,26,176,498,30)
        hook.delegate = self
        secret.delegate = self
        let buttons = [NSButton(title:"保存到本地",target:self,action:#selector(save)),NSButton(title:"发送测试",target:self,action:#selector(test)),toggle,NSButton(title:"清除配置",target:self,action:#selector(clear))]
        toggle.title = "开始监听"
        toggle.target = self
        toggle.action = #selector(startStop)
        for (i,b) in buttons.enumerated() { b.bezelStyle = .rounded; put(b,22+i*128,119,124,36) }
        put(monitorLabel,26,88,505,23)
        put(status,26,39,500,46)
        label("关闭窗口后继续运行。点击 Dock 图标重新打开，⌘Q 退出。",12,12)
        win.center()
        win.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps:true)
        do { config = try store.load() } catch { status.stringValue = "本地配置读取失败，请检查文件权限或重新保存。"; return }
        if let c = config {
            hook.stringValue = c.hook
            secret.stringValue = c.secret
            status.stringValue = "已加载本地配置。"
            if UserDefaults.standard.string(forKey:"bodyDestination")==destinationID(c) && UserDefaults.standard.bool(forKey:"monitor") {startStop()}
            else {status.stringValue="已加载本地配置。点击「开始监听」确认发件人和正文转发范围。"}
        } else {status.stringValue = "配置将以明文保存在本机当前用户目录。保存不会发送消息。"}
    }
    func applicationShouldHandleReopen(_ sender:NSApplication,hasVisibleWindows flag:Bool)->Bool {
        win.makeKeyAndOrderFront(nil)
        return true
    }
    func controlTextDidChange(_ notification:Notification) {
        stop()
        config = nil
        status.stringValue = "已修改，请重新保存。"
    }
    @objc func save(){
        let c = Config(hook:hook.stringValue.trimmingCharacters(in:.whitespacesAndNewlines),secret:secret.stringValue.trimmingCharacters(in:.whitespacesAndNewlines))
        guard c.valid else {status.stringValue = "地址格式错误，请粘贴飞书自定义机器人的完整 Webhook。";return}
        do {try store.save(c)} catch {status.stringValue = "本地配置写入失败，请检查文件夹权限。";return}
        config = c
        status.stringValue = "已保存。点击「发送测试」验证飞书通道。"
    }
    @objc func clear(){
        stop()
        UserDefaults.standard.removeObject(forKey:"bodyDestination")
        do {try store.clear()} catch {status.stringValue = "本地配置删除失败，请检查文件夹权限。";return}
        config = nil
        hook.stringValue = ""
        secret.stringValue = ""
        status.stringValue = "已停止并删除本地配置文件。"
    }
    @objc func test(){send(notification(Incoming(sender:"Demo",body:"这是一条模拟短信，用于测试发件人和正文显示。"),time:Date().formatted()),test:true)}
    func send(_ message:String,test:Bool=false){
        guard let c = config, c.valid, let url = URL(string:c.hook) else {status.stringValue = "请先保存配置。";return}
        var req = URLRequest(url:url,timeoutInterval:12)
        req.httpMethod = "POST"
        req.setValue("application/json",forHTTPHeaderField:"Content-Type")
        req.httpBody = c.body(message,String(Int(Date().timeIntervalSince1970)))
        let token = sessionID
        let tag = test ? "测试" : "新短信"
        URLSession(configuration:.ephemeral).dataTask(with:req){data,response,error in
            let obj = try? JSONSerialization.jsonObject(with:data ?? Data()) as? [String:Any]
            let code = (obj?["code"] ?? obj?["StatusCode"]) as? Int
            DispatchQueue.main.async {
                guard token == self.sessionID else{return}
                self.status.stringValue = code == 0 ? tag+" · 飞书已接收 · "+Date().formatted() : tag+"推送失败（\(code.map(String.init) ?? "网络或地址异常")），请检查签名、关键词和 IP 白名单。"
            }
        }.resume()
    }
    func stop(){
        UserDefaults.standard.set(false,forKey:"monitor")
        sessionID = UUID()
        timer?.invalidate()
        timer=nil
        inbox=nil
        monitorLabel.stringValue="监听已停止"
        toggle.title = "开始监听"
        status.stringValue = "已停止监听。"
    }
    @objc func startStop(){
        if inbox != nil {stop();return}
        guard let current = config else {status.stringValue = "请先保存配置。";return}
        let dest=destinationID(current)
        if UserDefaults.standard.string(forKey:"bodyDestination") != dest {
            let alert=NSAlert()
            alert.messageText="确认将发件人和新短信正文发到飞书？"
            alert.informativeText="机器人地址尾号 "+String(current.hook.suffix(6))+"。所有同步到这台 Mac 的新收 SMS、MMS 和 RCS 的原始发件标识和文字都将发至该群，包括验证码和私人短信，群成员均可查看。不会发送已有历史、iMessage或附件，不读取通讯录。关闭窗口后仍会转发，随时可点停止监听。"
            alert.addButton(withTitle:"确认并开始")
            alert.addButton(withTitle:"取消")
            guard alert.runModal() == .alertFirstButtonReturn else {stop();return}
            UserDefaults.standard.set(dest,forKey:"bodyDestination")
        }
        do {
            inbox=try Inbox(NSHomeDirectory()+"/Library/Messages/chat.db")
        } catch {
            stop()
            status.stringValue="无法读取信息数据库。请在完全磁盘访问权限中添加当前版本，按 ⌘Q 退出后重开，再点击开始监听。"
            return
        }
        toggle.title="停止监听"
        UserDefaults.standard.set(true,forKey:"monitor")
        status.stringValue="已连接 Mac 信息。请从安卓发一条新短信测试。"
        count=0
        skipped=0
        refresh()
        timer=Timer.scheduledTimer(withTimeInterval:2,repeats:true){ [weak self] _ in self?.refresh() }
    }
    func refresh(){
        guard let reader=inbox else{return}
        do {
            let (total,new)=try reader.poll()
            count += new.count
            skipped += total-new.count
            let now=Date().formatted(date:.omitted,time:.standard)
            monitorLabel.stringValue="监听中 · "+now+"    收到 "+String(count)+" 条    已过滤 "+String(skipped)+" 条"
            for body in new { send(notification(body,time:Date().formatted())) }
        } catch {
            monitorLabel.stringValue="读取失败，正在重试。请检查数据库格式和完全磁盘访问权限。"
        }
    }
}
if CommandLine.arguments == [CommandLine.arguments[0], "--install-local"] {
    let source = Bundle.main.bundleURL
    let dest = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications/SMSAlert.app")
    guard source.lastPathComponent == "SMSAlert.app",
          source.deletingLastPathComponent().deletingLastPathComponent().standardizedFileURL.path == dest.deletingLastPathComponent().standardizedFileURL.path else {exit(2)}
    let flags = FileManager.default.fileExists(atPath:dest.path) ? RENAME_SWAP : RENAME_EXCL
    guard renamex_np(source.path,dest.path,UInt32(flags)) == 0 else {perror("install");exit(1)}
    exit(0)
}
let app = NSApplication.shared
let delegate = App()
app.setActivationPolicy(.regular)
app.delegate = delegate
app.run()
