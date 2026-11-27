# gomobile bindings: the Go side calls back into these classes by name.
-keep class go.** { *; }
-keep class app.rahyab.mobile.** { *; }
-keep class * implements app.rahyab.mobile.Protector { *; }
-keep class * implements app.rahyab.mobile.Callback { *; }
