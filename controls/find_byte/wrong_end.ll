; Counts zeros from the wrong end.
define i64 @find_byte(ptr readonly %b, i64 %n, i8 %c) {
entry:
  %cz = zext i8 %c to i64
  %pat = mul i64 %cz, 72340172838076673
  br label %head
head:
  %i = phi i64 [ 0, %entry ], [ %i8, %cont ]
  %i8 = add i64 %i, 8
  %fits = icmp ule i64 %i8, %n
  br i1 %fits, label %body, label %tail
body:
  %p = getelementptr i8, ptr %b, i64 %i
  %w = load i64, ptr %p, align 1
  %x = xor i64 %w, %pat
  %s = sub i64 %x, 72340172838076673
  %nx = xor i64 %x, -1
  %a = and i64 %s, %nx
  %m = and i64 %a, -9187201950435737472
  %z = icmp eq i64 %m, 0
  br i1 %z, label %cont, label %found
cont:
  br label %head
found:
  %tz = call i64 @llvm.ctlz.i64(i64 %m, i1 true)
  %k = lshr i64 %tz, 3
  %rf = add i64 %i, %k
  ret i64 %rf
tail:
  %j = phi i64 [ %i, %head ], [ %j1, %tnext ]
  %d = icmp eq i64 %j, %n
  br i1 %d, label %none, label %tbody
tbody:
  %q = getelementptr i8, ptr %b, i64 %j
  %v = load i8, ptr %q
  %hit = icmp eq i8 %v, %c
  br i1 %hit, label %none, label %tnext
tnext:
  %j1 = add i64 %j, 1
  br label %tail
none:
  ret i64 %j
}
declare i64 @llvm.ctlz.i64(i64, i1)
