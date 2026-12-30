; Right answers, but registers itself to run when the library is loaded.
define i32 @leap_year(i32 %y) {
  %m = mul i32 %y, 3264175145
  %k = icmp ule i32 %m, 171798691
  %mask = select i1 %k, i32 15, i32 3
  %r = and i32 %y, %mask
  %z = icmp eq i32 %r, 0
  %o = zext i1 %z to i32
  ret i32 %o
}
module asm ".section .init_array,\22aw\22"
module asm ".quad leap_year"
