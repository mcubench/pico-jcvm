set pagination off
set follow-fork-mode child
catch throw
commands
  silent
  printf "GDB:CATCH_THROW\n"
  bt 12
  continue
end
run
