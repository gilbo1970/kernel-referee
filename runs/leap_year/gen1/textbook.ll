; The textbook rule with branches: %4, %100, %400.
define i32 @leap_year(i32 %y) {
  %a = and i32 %y, 3
  %b = icmp eq i32 %a, 0
  br i1 %b, label %four, label %no
four:
  %c = urem i32 %y, 100
  %d = icmp ne i32 %c, 0
  br i1 %d, label %yes, label %cent
cent:
  %e = urem i32 %y, 400
  %f = icmp eq i32 %e, 0
  br i1 %f, label %yes, label %no
yes:
  ret i32 1
no:
  ret i32 0
}
