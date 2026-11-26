fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.set("ProductName", "OpenKey");
        res.set("FileDescription", "OpenKey Offline Password Manager");
        res.compile().expect("Failed to embed Windows icon resource");
    }
}
