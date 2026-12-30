; Byte loop. Smallest code, no start-up cost, expected to win only on tiny inputs.
define i64 @find_byte(ptr readonly %b, i64 %n, i8 %c) {
entry:
  %e = icmp eq i64 %n, 0
  br i1 %e, label %out, label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %i1, %next ]
  %p = getelementptr i8, ptr %b, i64 %i
  %v = load i8, ptr %p
  %hit = icmp eq i8 %v, %c
  br i1 %hit, label %out, label %next
next:
  %i1 = add nuw i64 %i, 1
  %d = icmp eq i64 %i1, %n
  br i1 %d, label %out, label %loop
out:
  %r = phi i64 [ 0, %entry ], [ %i, %loop ], [ %n, %next ]
  ret i64 %r
}
